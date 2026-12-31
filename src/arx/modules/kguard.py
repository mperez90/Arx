"""Arx · kguard — lo que el núcleo decide antes de que pase (0.1.2 · cobertura-kernel: H1, H5, H7 e idea B).

Revisión 0.1.2, anexo 06, y sus tres rondas de revisión. Programas eBPF en ganchos LSM, ensamblados aquí como los de
bpflsm/kbrake/modguard (sin libbpf ni clang; desplazamientos del BTF de ESTE núcleo; el verificador del núcleo
comprueba cada carga), que carga y mantiene arx-gate. Todos apuntan en un mismo mapa (LRU por clase y proceso; los
espacios de nombres de usuario, en otro, por cuenta) con un contador que el gate mira cada 200 ms.

Qué se niega con `kernel.guard: enforce` (lo de fábrica en 0.1.2) y qué solo se apunta:
  · `task_fix_setuid` (H1): un proceso SIN ningún uid 0 que pasa a uid 0 solo puede con CAP_SETUID (una capacidad mal
    dada o robada). Se niega a los servicios y a las sesiones comprobadas que no administran, salvo un programa con la
    capacidad de fichero aprendida o de un paquete verificado (el selinux_child de SSSD), reconocido por su inodo.
  · `task_fix_setgid`/`task_fix_setgroups` (S18): solo desde el espacio de nombres de usuario inicial y solo hacia un
    grupo sensible que no tenía (0, disk, docker, shadow, sudo, wheel, adm, admin); se niega a las sesiones comprobadas
    que no administran.
  · `ptrace_access_check` (H5: PTRACE_ATTACH/SEIZE, /proc/<pid>/mem, process_vm_readv/writev) sobre víctimas que
    guardan contraseñas o llaves (por el nombre de su PROCESO), `file_open`/`file_ioctl` sobre un disco montado (H7:
    escritura, BLKPG, el dispositivo de paso directo) y `unix_stream_connect` al agente de SSH de otra persona (H5;
    su dueño es quien hizo listen()): solo se apuntan; con `kernel.strict: true` también se niegan a las sesiones
    comprobadas que no administran.
  · `userns_create` (6.1+): solo se apunta (privwatch lo cruza con una escalada que le siga).

La clase de quien llama la decide el propio programa (classify): lo marcado por una escalada sin razón, «no
administra»; sin loginuid, servicio; una sesión que se hizo root con un su/sudo autenticado, de administración (antes
que la lista de «no administra»); una cuenta comprobada que no administra; una que administra, dentro de su
user-<uid>.slice; un loginuid que no se sabe clasificar solo es «desconocido» dentro de su propia slice (fuera, un
servicio que escribió un loginuid). Quién administra lo pone el gate en mapas del núcleo, sin fichero que root pueda
editar: lo que sabe él mismo sin lanzar nada (uid 0, grupos por NSS, doas, pam_wheel) y lo que le dice el guardián
por su socket, que sí puede preguntar a sudo (Accounts; revisión 0.1.2, gatefix). A lo desconocido no se le niega nada,
salvo a una cuenta con sesión que siguió sin poder comprobarse (lastknown: ni lo último que se supo, ni los grupos de su
sesión, ni un minuto después): a ella, solo lo que no hace ninguna cuenta que no administra (UNPROVEN_HOOKS: correr un
programa que solo existe en memoria, escribir en su propia memoria de código y pedir ser root sin ser root). Sin el LSM `bpf`
(Ubuntu sin `lsm=…,bpf`) o sin BTF no carga: quedan el conector (privwatch) y auditd. Sin bpf_get_current_task_btf
(< 5.11) se carga sin loginuid y solo apunta; si el verificador rechaza la exención de fcaps, carga sin ella.
"""
from __future__ import annotations

import ctypes
import functools
import os
import re
import select
import signal
import stat
import struct
import threading
import time

from arx import memo, runcmd
from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import bpfasks, hookmode, kept, lastknown, proctrace, rareasks, sealedcopy, statsig, unitpowers, vitals
from arx.textio import textlines

HOOKS = {"setuid": "bpf_lsm_task_fix_setuid", "ptrace": "bpf_lsm_ptrace_access_check", "blk": "bpf_lsm_file_open",
         "agent": "bpf_lsm_unix_stream_connect", "userns": "bpf_lsm_userns_create", "blkpg": "bpf_lsm_file_ioctl",
         # revisión de seguridad 0.1.2 (S18): con CAP_SETGID, setgid() o setgroups() a disk/docker/shadow sin aviso
         "setgid": "bpf_lsm_task_fix_setgid", "setgroups": "bpf_lsm_task_fix_setgroups"}
KIND = {"setuid": 1, "ptrace": 2, "blk": 3, "agent": 4, "userns": 5, "setgid": 6, "setgroups": 7, "blkpg": 8}
KIND_NAME = {v: k for k, v in KIND.items()}
# 0.1.2 · lim-kernel (L1-1 a L1-4): los programas de kshield (memoria anónima, set-uid inyectado, credenciales
# falsificadas, lockdown propio, swap) usan esta misma maquinaria: su clase, su registro y su política. Su tipo de
# registro lo decide cada filtro (mmapx y memopen tienen varias reglas) y su decisión por clase también (pila P).
from arx.modules import kshield as _ks  # noqa: E402
HOOKS.update(_ks.HOOKS)
KIND.update({h: _ks.HOOK_KIND[h] for h in _ks.HOOKS})
KIND_NAME.update({v: k for k, v in _ks.KIND.items()})
LAST = ("memexec", "memopen", "mmapx")      # los más largos de comprobar: al final, para que ninguno espere por ellos
SHIELD_HOOKS = tuple(_ks.HOOKS)
SUB_HOOK = {"memexec": "memexec", "memmap": "mmapx", "suidmap": "mmapx", "swapread": "memopen", "selfmem": "memopen",
            "credforge": "memopen", "memdev": "memdev", "execmem": "mmapx", "libw": "mmapx", "scriptw": "memopen",
            "anonscript": "memopen", "netfam": "sockfam", "autoload": "autoload",
            "bpfload": "bpfprog", proctrace.NAME: proctrace.HOOK}   # el tipo de registro → el programa que lo apunta
# Qué se niega en cada gancho (con la política en «enforce» y sabiendo quién administra): sesiones de quien no
# administra siempre; servicios (sin loginuid) solo en setuid (un servicio no tiene por qué pasar a root con setuid)
# Tercera ronda (punto 13): setgid/setgroups solo a sesiones COMPROBADAS que no administran (y solo hacia un grupo
# sensible, desde el espacio de nombres de usuario inicial: punto 3)
DENY_SERVICES = {"setuid": True, "ptrace": False, "blk": False, "agent": False, "userns": False, "setgid": False,
                 "setgroups": False, "blkpg": False}
DENY_SESSIONS = {"setuid": True, "ptrace": True, "blk": True, "agent": True, "userns": False, "setgid": True,
                 "setgroups": True, "blkpg": True}
F_ENFORCE = {"setuid": 2, "ptrace": 4, "blk": 8, "agent": 16, "userns": 0, "setgid": 2, "setgroups": 2, "blkpg": 8,
             **_ks.F_ENFORCE}
DENY_SERVICES.update({h: True for h in SHIELD_HOOKS})   # la decisión fina la da el filtro (P)
DENY_SESSIONS.update({h: True for h in SHIELD_HOOKS})
PTRACE_MODE_ATTACH = 0x02
FMODE_WRITE = 0x2
S_IFMT, S_IFBLK = 0o170000, 0o060000
HELPER_CURRENT_TASK_BTF = 158
HELPER_PROBE_READ_KERNEL = 113
HELPER_PROBE_READ_KERNEL_STR = 115
UNSET = 0xFFFFFFFF
MAX_LOG = 2048
MAX_USERNS = 1024   # S17: los espacios de nombres de usuario, en su propio mapa y por cuenta
MAX_ADMINS = 4096
MAX_MOUNTED = 1024
MAX_AGENTS = 1024
VALUE = 104     # n, ktime, uid_gid, loginuid, cgroup de 2º nivel, a, b, decisión|clase<<8, nacimiento, comm, comm2
# La clase de quien llama (revisión 0.1.2, S5/S6/O1): «administra» es la cuenta administradora DENTRO de su propia
# user-<loginuid>.slice (un servicio no puede entrar en user.slice) o una sesión que se hizo root con un su/sudo/doas/
# pkexec autenticado; «no administra» es lo COMPROBADO (o un proceso que escaló sin razón); sin loginuid, un servicio;
# lo demás, desconocido: solo se apunta, nunca se niega ni se para.
CLS_UNKNOWN, CLS_SERVICE, CLS_NONADMIN, CLS_ADMIN, CLS_UNIT, CLS_UNPROVEN = 0, 1, 2, 3, 4, 5
# «unit» (solo en memdev, con la autoprotección puesta): lo que arrancó systemd desde una unidad que Arx no conoce
CLASS_NAME = {CLS_UNKNOWN: "unknown", CLS_SERVICE: "service", CLS_NONADMIN: "nonadmin", CLS_ADMIN: "admin",
              CLS_UNIT: "unit", CLS_UNPROVEN: "unknown"}
# «sin comprobar»: una desconocida de la que no se supo a tiempo (lastknown). Solo en estos ganchos, y en ellos solo lo que
# no hace ninguna cuenta que no administra; en los demás sigue siendo desconocida
UNPROVEN_HOOKS = ("setuid", "memexec", "mmapx", "memopen")
POLL_S = 0.2
# las víctimas de H5 (su comm del núcleo: 15 caracteres)
VICTIMS = ("sshd", "sshd-session", "sshd-auth", "sudo", "sudo-rs", "su", "su-rs", "ssh-agent", "gpg-agent",
           "systemd-logind", "polkitd", "login", "passwd", "unix_chkpwd", "sssd", "sssd_be", "gnome-keyring-d", "keepassxc", "vault", "krb5kdc")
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
                        "mkswap", "swapon", "fsck", "blkdeactivate", "kpartx", "drbdsetup", "zpool",
                        # revisión de operación 0.1.2 (O6): el arranque (grub en BIOS desde unattended-upgrades), LVM
                        # thin (dmeventd), firmware (fwupd), lo de systemd y las imágenes de CSI (busybox)
                        "grub-install", "grub-bios-setup", "grub2-install", "grub2-bios-setup", "dmeventd", "fwupd",
                        "fwupdtool", "systemd-cryptsetup", "systemd-repart", "systemd-makefs", "losetup", "wipefs",
                        "mke2fs", "mkdosfs", "busybox", "e4defrag", "xfs_repair", "fdisk", "gdisk", "blockdev"})
DISK_TOOL_PREFIXES = ("mkfs.", "fsck.")
# BLKPG (añadir o cambiar una partición) sobre un disco montado: una partición que se solapa con la montada es otra forma
# de escribir encima (S14)
BLKPG = 0x1269
S_IFCHR = 0o020000
DEV_BLK, DEV_CHR = 1, 2


CREDENTIAL_HOOKS = ("setuid", "setgid", "setgroups")
STRICT_HOOKS = ("ptrace", "blk", "agent")


def settings(cfg: dict | None) -> dict:
    """`kernel.guard`: «enforce» (por defecto), «observe» (solo apunta) u «off». Revisión 0.1.2 (bloque 11): en 0.1.2
    «enforce» niega solo en los ganchos de credenciales (setuid/setgid/setgroups, con la excepción de las capacidades de
    fichero aprendidas) y las cargas de BPF (modguard); memoria, discos y agentes solo apuntan salvo con
    `kernel.strict: true`."""
    k = (cfg or {}).get("kernel") if isinstance((cfg or {}).get("kernel"), dict) else {}
    mode = str(k.get("guard", "enforce")).lower()
    mode = mode if mode in ("enforce", "observe", "off") else "enforce"
    strict = k.get("strict") is True
    # 0.1.2 · lim-kernel: con «enforce», también lo inequívoco de kshield (ejecutar desde memoria, código escribible en
    # un set-uid, una credencial falsificada, /proc/kcore, swap y BPF que lee el núcleo según la clase)
    return {"mode": mode, "strict": strict,
            "rare": str(k.get("autoload", "enforce")).lower() != "observe",
            "enforce_hooks": CREDENTIAL_HOOKS + SHIELD_HOOKS + (STRICT_HOOKS if strict else ()) if mode == "enforce"
            else ()}


# ── BTF ──────────────────────────────────────────────────────────────────────
def offsets(btf: b.BTF) -> dict:
    """Lo que cada programa necesita de ESTE núcleo. `hooks` solo trae los que se pueden cargar."""
    from arx.modules import kbrake
    m = btf.member
    out: dict = {"hooks": {}, "arg": {},
                 "loginuid": m("task_struct", "loginuid"), "sessionid": m("task_struct", "sessionid"),
                 "tgid": m("task_struct", "tgid"), "group_leader": m("task_struct", "group_leader"),
                 "start_boottime": m("task_struct", "start_boottime") or m("task_struct", "real_start_time"),
                 "comm": m("task_struct", "comm"),
                 "cred_uid": m("cred", "uid"), "cred_euid": m("cred", "euid"), "cred_suid": m("cred", "suid"),
                 "cred_fsuid": m("cred", "fsuid"), "cred_gid": m("cred", "gid"), "cred_egid": m("cred", "egid"),
                 "cred_sgid": m("cred", "sgid"), "cred_fsgid": m("cred", "fsgid"),
                 "f_mode": m("file", "f_mode"), "f_inode": m("file", "f_inode"), "i_mode": m("inode", "i_mode"),
                 "i_rdev": m("inode", "i_rdev"), "i_ino": m("inode", "i_ino"), "d_inode": m("dentry", "d_inode"),
                 "unix_path": m("unix_sock", "path"), "path_dentry": m("path", "dentry"),
                 "d_name": m("dentry", "d_name"), "d_parent": m("dentry", "d_parent"), "qstr_name": m("qstr", "name"),
                 "i_uid": m("inode", "i_uid"), "sk_peer_cred": m("sock", "sk_peer_cred"),
                 # bloque 7 (O7): el ejecutable de quien pide el cambio, por su inodo y su dispositivo
                 "mm": m("task_struct", "mm"), "exe_file": m("mm_struct", "exe_file"), "i_sb": m("inode", "i_sb"),
                 "s_dev": m("super_block", "s_dev"),
                 # tercera ronda (punto 3): el espacio de nombres de usuario de la credencial nueva y sus grupos
                 "cred_user_ns": m("cred", "user_ns"), "ns_level": m("user_namespace", "level"),
                 "cred_group_info": m("cred", "group_info"), "gi_ngroups": m("group_info", "ngroups"),
                 "gi_gid": m("group_info", "gid")}
    uids = ("cred_uid", "cred_euid", "cred_suid", "cred_fsuid")
    need = {"setuid": (("new", "old"), uids),
            "setgid": (("new", "old"), uids + ("cred_gid", "cred_egid", "cred_sgid", "cred_fsgid", "cred_user_ns",
                                               "ns_level")),
            "setgroups": (("new", "old"), uids + ("cred_gid", "cred_egid", "cred_sgid", "cred_fsgid", "cred_user_ns",
                                                  "ns_level", "cred_group_info", "gi_ngroups", "gi_gid")),
            "ptrace": (("child", "mode"), ("tgid", "comm", "group_leader")),
            "blk": (("file",), ("f_mode", "f_inode", "i_mode", "i_rdev")),
            "blkpg": (("file", "cmd"), ("f_inode", "i_mode", "i_rdev")),
            "agent": (("other",), ("unix_path", "path_dentry", "d_inode", "i_ino", "d_name", "d_parent",
                                   "qstr_name", "sk_peer_cred", "cred_euid")),
            "userns": ((), ())}
    out.update(_ks.offsets(btf))
    out["func_ids"] = {f: btf.find(btf.KIND_FUNC, f) for f in _ks.TRACK_FUNCS + ("commit_creds", *_ks.EXE_CHANGES.values(),
                                                                                              unitpowers.LINK_HOOK, unitpowers.LINK_TEXT)}
    changes = {n: kbrake.func_params(btf, f) or [] for n, f in _ks.EXE_CHANGES.items()}
    out["dentry_arg"] = {n: p.index("dentry") for n, p in changes.items() if "dentry" in p}
    text = kbrake.func_params(btf, unitpowers.LINK_TEXT) or []
    out["link_arg"] = text.index("link") if "link" in text else None
    need.update({h: (_ks.ARGS[h], _ks.needs(h)) for h in SHIELD_HOOKS})
    for hook, func in HOOKS.items():
        tid = btf.find(btf.KIND_FUNC, func)
        params = kbrake.func_params(btf, func) or []
        names, fields = need[hook]
        if tid is None:
            continue                                         # el núcleo no trae esa función: lo normal
        lack = [n for n in names if n not in params] + [f for f in fields if out.get(f) is None]
        if lack:
            # revisión de kshieldfix: la función existe pero falta un parámetro o un campo (un núcleo que los renombró):
            # no es «el núcleo no lo trae», es algo que Arx no sabe seguir aquí, y se dice
            out.setdefault("incomplete", {})[hook] = ", ".join(lack[:4])
            continue
        out["hooks"][hook] = tid
        out["arg"][hook] = {n: params.index(n) for n in names}
    return out


# ── el ensamblador de cada programa ──────────────────────────────────────────
V = -120                  # el valor del registro, en la pila: [V, V+104)
O_N, O_KT, O_UG, O_LU, O_CG, O_A, O_B, O_DEC, O_BIRTH, O_COMM, O_COMM2 = 0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 88
KEY = -8
SCRATCH = -128
SC3 = -136
AG_TMP, AG_NAME, AG_PARENT = -144, -168, -176      # punteros y nombres del agente (bloque 4)
FK = -192                                          # la clave (inodo, dispositivo) del ejecutable (bloque 7)
GB, MN, MO = -320, -328, -336                      # grupos leídos (32 × 4 bytes) y las máscaras nueva y vieja
GROUPS_MAX = 32
FCAP_FIELDS = ("mm", "exe_file", "f_inode", "i_ino", "i_sb", "s_dev", "ctime_sec", "ctime_nsec")
DEC_ALLOW, DEC_DENY, DEC_FCAP = 0, 1, 2
# 0.1.2 · lim-kernel (Rocky 9): «parado por el núcleo». Sin el gancho task_fix_setgroups (Linux < 5.17: el 5.14 de
# RHEL 9, el 5.15 de Ubuntu 22.04), setgroups() se mira en un fentry de commit_creds: lo que va a aplicar está ya en
# la cred nueva (memoria del núcleo, sin carrera con la lista del usuario), pero un fentry no puede negar. En vez de
# negar, el propio núcleo le manda SIGSTOP: se detiene al volver de la llamada, antes de ejecutar una sola instrucción
# con el grupo nuevo, y el gate lo retiene (reversible con arx undo)
DEC_KSTOP = 3
HELPER_SEND_SIGNAL = 109
SIGSTOP = 19
# lo que escribe el filtro de cada gancho (el resto se pone a cero DESPUÉS del filtro: en cada file_open del sistema que
# no interesa no se paga; revisión de operación O13)
WRITES = {"setuid": (O_A, O_B), "setgid": (O_A, O_B), "setgroups": (O_A, O_B),
          "ptrace": (O_A, O_COMM2, O_COMM2 + 8), "blk": (O_A,), "agent": (O_A, O_B), "userns": (O_A, O_B),
          "blkpg": (O_A, O_B), **{h: (O_A, O_B, O_COMM2, O_COMM2 + 8) for h in SHIELD_HOOKS}}
for _h in ("memopen", "mmapx"):
    WRITES[_h] += (O_DEC,)        # de quién es el guion y sus permisos (unitpowers.script), encima de la decisión y la clase
# Los sockets de un agente de SSH, por su nombre y el de su directorio (lo reconoce el núcleo al conectar):
#   ssh-*/agent.<pid>   (ssh-agent y el reenvío de sshd)   ·  S.gpg-agent.ssh  ·  ssh-agent.socket (systemd)
#   agent/s.*           (OpenSSH ≥ 10.1, ~/.ssh/agent)     ·  keyring/ssh y gcr/ssh (GNOME)
AGENT_NAMES = ((b"S.gpg-agent.ssh\0", None), (b"ssh-agent.socket\0", None), (b"ssh\0", b"keyring\0"),
               (b"ssh\0", b"gcr\0"), (b"s.", b"agent\0"))


def _lsh(dst: int, imm: int) -> bytes:
    return b.insn(0x67, dst, 0, 0, imm)


def _or_reg(dst: int, src: int) -> bytes:
    return b.insn(0x4F, dst, src)


def _ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def _xor_reg(dst: int, src: int) -> bytes:
    return b.insn(0xAF, dst, src)


def _or_sensitive(slot: int, fds: dict, label: str) -> list:
    """r2 = un gid: si es sensible (mapa `sgids` → su bit), lo suma a la máscara de la pila [slot]. Usa r0-r3."""
    return [b.stx_w(10, 2, SCRATCH), b.ld_map_fd(1, fds["sgids"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, label),
            b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, slot), _or_reg(2, 1), b.stx_dw(10, 2, slot), label]


def _gid_mask(cred_reg: int, slot: int, off: dict, fds: dict) -> list:
    """[slot] = la máscara de grupos sensibles de cred->group_info (hasta GROUPS_MAX, leídos con probe_read en GB).
    Usa r0-r5 y r9 (la clase aún no se calculó)."""
    tag = f"m{slot}"
    out = [b.st_dw(10, slot, 0)] + [b.st_dw(10, GB + i, 0) for i in range(0, GROUPS_MAX * 4, 8)]
    out += [b.ldx_dw(4, cred_reg, off["cred_group_info"]), ("jeq_imm", 4, 0, f"{tag}_end"),
            b.ldx_w(9, 4, off["gi_ngroups"]),
            ("jgt_imm", 9, GROUPS_MAX, f"{tag}_cap"), ("ja", f"{tag}_read"),
            f"{tag}_cap", b.mov_imm(9, GROUPS_MAX),
            f"{tag}_read",
            b.mov_reg(2, 9), _lsh(2, 2), b.mov_reg(3, 4), b.add_imm(3, off["gi_gid"]),
            b.mov_reg(1, 10), b.add_imm(1, GB), b.call(HELPER_PROBE_READ_KERNEL)]
    for i in range(GROUPS_MAX):
        out += [b.mov_imm(1, i), ("jgt_reg", 9, 1, f"{tag}_g{i}"), ("ja", f"{tag}_end"), f"{tag}_g{i}",
                b.ldx_w(2, 10, GB + 4 * i), *_or_sensitive(slot, fds, f"{tag}_n{i}")]
    return out + [f"{tag}_end"]


def _probe(dst_off: int, size: int, src_reg: int) -> list:
    """bpf_probe_read_kernel(fp+dst_off, size, src_reg)."""
    return [b.mov_reg(3, src_reg), b.mov_reg(1, 10), b.add_imm(1, dst_off), b.mov_imm(2, size),
            b.call(HELPER_PROBE_READ_KERNEL)]


def _zero(hook: str | None = None) -> list:
    keep = set(WRITES.get(hook, ())) if hook else set()
    return [b.st_dw(10, V + i, 0) for i in range(0, VALUE, 8) if i not in keep] + \
        [b.st_dw(10, KEY, 0), b.st_dw(10, SCRATCH, 0), b.st_dw(10, SC3, 0)]


def is_agent_name(name: bytes, parent: bytes) -> bool:
    """Lo mismo que decide el programa (para las pruebas y para quien lea esto): ¿es el socket de un agente de SSH?"""
    if parent.startswith(b"ssh-") and name.startswith(b"agent.") and name[6:7].isdigit():
        return True
    for n, par in AGENT_NAMES:
        nm = name + b"\0" if not name.endswith(b"\0") else name
        if (nm.startswith(n) if n.endswith(b"\0") else name.startswith(n)) and \
                (par is None or (parent + b"\0").startswith(par)):
            return True
    return False


def _ld_imm64(dst: int, value: int) -> bytes:
    return b.insn(0x18, dst, 0, 0, struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0]) + \
        b.insn(0, 0, 0, 0, struct.unpack("<i", struct.pack("<I", (value >> 32) & 0xFFFFFFFF))[0])


def _and_reg(dst: int, src: int) -> bytes:
    return b.insn(0x5F, dst, src)


def _match(base: int, data: bytes, fail: str) -> list:
    """Los bytes de la pila en [base, base+len) son `data` (de 8 en 8, con máscara en el último); si no, a `fail`."""
    out = []
    for i in range(0, len(data), 8):
        chunk = data[i:i + 8]
        val = int.from_bytes(chunk.ljust(8, b"\0"), "little")
        out += [b.ldx_dw(2, 10, base + i)]
        if len(chunk) < 8:
            out += [_ld_imm64(3, (1 << (8 * len(chunk))) - 1), _and_reg(2, 3)]
        out += [_ld_imm64(3, val), ("jne_reg", 2, 3, fail)]
    return out


def _agent_names() -> list:
    """Las reglas de AGENT_NAMES sobre el nombre (AG_NAME) y el del directorio (AG_PARENT); si ninguna, «allow»."""
    out = []
    # ssh-*/agent.<dígito>…
    out += [*_match(AG_PARENT, b"ssh-", "an1"), *_match(AG_NAME, b"agent.", "an1"),
            b.insn(0x71, 2, 10, AG_NAME + 6), b.add_imm(2, -48), ("jgt_imm", 2, 9, "an1"), ("ja", "is_agent"), "an1"]
    for i, (name, parent) in enumerate(AGENT_NAMES, 2):
        out += _match(AG_NAME, name, f"an{i}")
        if parent:
            out += _match(AG_PARENT, parent, f"an{i}")
        out += [("ja", "is_agent"), f"an{i}"]
    return out + [("ja", "allow")]


def _filter(hook: str, off: dict, fds: dict) -> list:
    """Lo propio de cada gancho: decide si interesa (si no, a «allow») y deja `a`, `b` y comm2 en la pila.
    r6 = ctx al entrar."""
    if hook in _ks.FILTERS:
        return _ks.FILTERS[hook](off, fds, sleepable=bool(fds.get("_sleepable")))
    arg = off["arg"].get(hook) or {"new": 0, "old": 1}
    if hook in ("setuid", "setgid", "setgroups"):
        # Revisión de seguridad 0.1.2 (S1): candidato si NINGUNO de los cuatro uid de antes (real, efectivo, guardado,
        # de ficheros) era 0 (si no, vuelve a un 0 que ya tenía); en setuid, además, si alguno de los cuatro nuevos lo
        # es (setresuid(-1,-1,0) y setfsuid(0) también). Tercera ronda (punto 3, O-N1/O-N2): setgid y setgroups solo
        # desde el espacio de nombres de usuario inicial (en un contenedor sin privilegios su root es el kuid 100000 y
        # cada initgroups de su sshd, cron o apt era candidato) y solo hacia un grupo SENSIBLE (0, disk, docker,
        # shadow, sudo, wheel, adm, admin) que no tenía: mpm-itk con sus vhosts o el krb5_child de SSSD
        # (setgroups(0, NULL)) dejan de caer.
        uids = ("cred_uid", "cred_euid", "cred_suid", "cred_fsuid")
        if fds.get("_fentry"):   # commit_creds(new): la vieja es la de la tarea actual
            out = [b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"),
                   b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
                   b.ldx_dw(8, 0, off["task_cred"]), ("jeq_imm", 8, 0, "allow")]
        else:
            out = [b.ldx_dw(7, 6, 8 * arg["new"]), b.ldx_dw(8, 6, 8 * arg["old"])]
        for f in uids:
            out += [b.ldx_w(2, 8, off[f]), ("jeq_imm", 2, 0, "allow")]
        out += [b.ldx_w(2, 8, off["cred_uid"]), b.stx_dw(10, 2, V + O_A)]   # a = el uid de antes
        if hook == "setuid":
            for f in uids:
                out += [b.ldx_w(2, 7, off[f]), ("jeq_imm", 2, 0, "cand")]
            out += [("ja", "allow"), "cand", b.mov_imm(2, 0), b.stx_dw(10, 2, V + O_B)]
            return out
        out += [b.ldx_dw(2, 7, off["cred_user_ns"]), ("jeq_imm", 2, 0, "allow"),
                b.ldx_w(2, 2, off["ns_level"]), ("jne_imm", 2, 0, "allow")]   # solo el espacio de nombres inicial
        gids = ("cred_gid", "cred_egid", "cred_sgid", "cred_fsgid")
        if hook == "setgid":
            for i, f in enumerate(gids):
                out += [b.ldx_w(2, 7, off[f])]
                for g in gids:
                    out += [b.ldx_w(3, 8, off[g]), ("jeq_reg", 2, 3, f"had{i}")]
                out += [b.stx_dw(10, 2, V + O_B), b.stx_w(10, 2, SCRATCH),          # b = el gid nuevo
                        b.ld_map_fd(1, fds["sgids"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
                        b.call(b.HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "cand"), f"had{i}"]
            return out + [("ja", "allow"), "cand"]
        # setgroups: la máscara de grupos sensibles de los nuevos, menos la de los viejos (sus grupos y sus 4 gid)
        out += _gid_mask(7, MN, off, fds) + _gid_mask(8, MO, off, fds)
        for f in gids:
            out += [b.ldx_w(2, 8, off[f]), *_or_sensitive(MO, fds, "og" + f)]
        # verificación final (N1): el núcleo ORDENA la lista antes del gancho; con más de GROUPS_MAX grupos, uno sensible
        # alto (shadow=42, docker) quedaba detrás de 32 gid bajos sin leer. Más de GROUPS_MAX: candidato siempre (b =
        # todos los bits); sin ser root casi nadie pide tantos grupos (initgroups lo hace root, que no llega aquí)
        out += [b.ldx_dw(4, 7, off["cred_group_info"]), ("jeq_imm", 4, 0, "sg_mask"),
                b.ldx_w(2, 4, off["gi_ngroups"]), ("jgt_imm", 2, GROUPS_MAX, "sg_many"),
                "sg_mask",
                b.ldx_dw(1, 10, MN), b.ldx_dw(2, 10, MO), b.mov_imm(3, -1), _xor_reg(2, 3), _and_reg(1, 2),
                ("jeq_imm", 1, 0, "allow"), ("ja", "sg_store"),
                "sg_many", b.mov_imm(1, -1),
                "sg_store", b.stx_dw(10, 1, V + O_B)]               # b = la máscara de lo ganado (todo: demasiados)
        return out
    if hook == "ptrace":
        return [
            b.ldx_dw(2, 6, 8 * arg["mode"]), b.and_imm(2, PTRACE_MODE_ATTACH), ("jeq_imm", 2, 0, "allow"),
            b.ldx_dw(7, 6, 8 * arg["child"]), ("jeq_imm", 7, 0, "allow"),
            b.ldx_w(8, 7, off["tgid"]), b.stx_dw(10, 8, V + O_A),           # a = la víctima
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32),
            ("jeq_reg", 0, 8, "allow"),                                     # a sí mismo
            ("jeq_imm", 0, 1, "allow"),                                     # systemd
            # tercera ronda (S19): por el nombre del PROCESO (group_leader->comm), no del hilo: engancharse al hilo
            # «gdbus» de polkitd o usar /proc/<pid>/task/<tid>/mem ya no pasa
            # 0.1.2 · lim-kernel (Rocky 9): el nombre como cadena, en un hueco puesto a cero. En núcleos cuyo
            # __set_task_comm copia con strlcpy sin rellenar (el 5.14 de RHEL 9, medido: tras «sshd» y su NUL quedan
            # restos del nombre de antes del exec), leer los 16 bytes metía basura detrás del NUL y la clave de
            # `victims` nunca casaba: la memoria de sshd, sudo o los agentes quedaba sin vigilar ni negar.
            # bpf_probe_read_kernel_str (5.5+) para en el NUL y deja el resto a cero
            b.ldx_dw(3, 7, off["group_leader"]), ("jeq_imm", 3, 0, "allow"), b.add_imm(3, off["comm"]),
            b.st_dw(10, V + O_COMM2, 0), b.st_dw(10, V + O_COMM2 + 8, 0),
            b.mov_reg(1, 10), b.add_imm(1, V + O_COMM2), b.mov_imm(2, 16), b.call(HELPER_PROBE_READ_KERNEL_STR),
            ("jgt_imm", 0, 16, "allow"),                                    # un error (negativo: enorme sin signo)
            b.ld_map_fd(1, fds["victims"]), b.mov_reg(2, 10), b.add_imm(2, V + O_COMM2),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
        ]
    if hook in ("blk", "blkpg"):
        # un disco montado (o lo que hay encima o debajo de él) abierto para escribir; también el paso directo SCSI/NVMe
        # de ese disco (/dev/sg*, /dev/ng*, el controlador: dispositivos de caracteres, S14). Clave: dev | tipo << 32
        out = [b.ldx_dw(7, 6, 8 * arg["file"]), ("jeq_imm", 7, 0, "allow")]
        if hook == "blk":
            out += [b.ldx_w(2, 7, off["f_mode"]), b.and_imm(2, FMODE_WRITE), ("jeq_imm", 2, 0, "allow")]
        else:
            out += [b.ldx_dw(2, 6, 8 * arg["cmd"]), _lsh(2, 32), b.rsh_imm(2, 32), ("jne_imm", 2, BLKPG, "allow"),
                    b.stx_dw(10, 2, V + O_B)]                                 # b = la orden (BLKPG)
        out += [b.ldx_dw(7, 7, off["f_inode"]), ("jeq_imm", 7, 0, "allow"),
                _ldx_h(2, 7, off["i_mode"]), b.and_imm(2, S_IFMT),
                b.mov_imm(3, DEV_BLK), ("jeq_imm", 2, S_IFBLK, "typed")]
        if hook == "blk":
            out += [b.mov_imm(3, DEV_CHR), ("jeq_imm", 2, S_IFCHR, "typed")]
        out += [("ja", "allow"), "typed",
                b.ldx_w(2, 7, off["i_rdev"]), _lsh(3, 32), _or_reg(2, 3),
                b.stx_dw(10, 2, V + O_A),                                     # a = el dispositivo y su tipo
                b.stx_dw(10, 2, SCRATCH),
                b.ld_map_fd(1, fds["mounted"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
                b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow")]
        return out
    if hook == "agent":
        # Revisión de operación 0.1.2 (O2, S13): ya no por el número de inodo (cada tmpfs numera desde 1: chocaba con el
        # socket del journal, de D-Bus o de php-fpm) ni por una lista que tarda 10 s en ver un socket nuevo. El propio
        # programa reconoce un agente de SSH por su nombre, en el momento de conectar: unix_sock(other)->path.dentry, su
        # nombre y el de su directorio; y su dueño, quien hizo listen() (sk_peer_cred). `other` es un
        # struct sock* y path vive después de él (en unix_sock): fuera del tipo, por eso con bpf_probe_read_kernel.
        return [
            b.ldx_dw(7, 6, 8 * arg["other"]), ("jeq_imm", 7, 0, "allow"),
            b.mov_imm(8, 0), b.add_imm(7, off["unix_path"] + off["path_dentry"]),
            *_probe(AG_TMP, 8, 7), ("jne_imm", 0, 0, "ag_map"),
            b.ldx_dw(8, 10, AG_TMP),                                              # r8 = la dentry del socket
            "ag_map",
            # 0.1.2 · lim-kernel (L1-5): antes que el nombre, ¿lo escucha un agente verificado? (kshield marca el
            # socket en listen()/accept() por el inodo del ejecutable: `ssh-agent -a /cualquier/ruta` también)
            b.ldx_dw(7, 6, 8 * arg["other"]), *_ks.agent_check(fds, 7, "is_agent"),
            ("jeq_imm", 8, 0, "allow"),
            b.mov_reg(7, 8), b.add_imm(7, off["d_name"] + off["qstr_name"]),
            *_probe(AG_TMP, 8, 7), ("jne_imm", 0, 0, "allow"),
            b.ldx_dw(7, 10, AG_TMP), ("jeq_imm", 7, 0, "allow"),
            *_probe(AG_NAME, 24, 7), ("jne_imm", 0, 0, "allow"),                 # su nombre (24 bytes)
            b.mov_reg(7, 8), b.add_imm(7, off["d_parent"]),
            *_probe(AG_TMP, 8, 7), ("jne_imm", 0, 0, "allow"),
            b.ldx_dw(7, 10, AG_TMP), ("jeq_imm", 7, 0, "allow"), b.add_imm(7, off["d_name"] + off["qstr_name"]),
            *_probe(AG_TMP, 8, 7), ("jne_imm", 0, 0, "allow"),
            b.ldx_dw(7, 10, AG_TMP), ("jeq_imm", 7, 0, "allow"),
            *_probe(AG_PARENT, 8, 7), ("jne_imm", 0, 0, "allow"),                # el de su directorio (8 bytes)
            *_agent_names(),
            "is_agent",
            # tercera ronda (S-N2): el dueño es quien hizo listen() (sk_peer_cred del socket que escucha, fijado en
            # listen()), no el dueño del fichero: un chown del socket ya no deja conectarse sin rastro
            b.ldx_dw(7, 6, 8 * arg["other"]), ("jeq_imm", 7, 0, "allow"),
            b.ldx_dw(2, 7, off["sk_peer_cred"]), ("jeq_imm", 2, 0, "allow"),
            b.ldx_w(3, 2, off["cred_euid"]), b.stx_dw(10, 3, V + O_A),          # a = el dueño del agente
            b.st_dw(10, V + O_B, 0), ("jeq_imm", 8, 0, "ag_done"),
            b.mov_reg(7, 8), b.add_imm(7, off["d_inode"]),
            *_probe(AG_TMP, 8, 7), ("jne_imm", 0, 0, "allow"),
            b.ldx_dw(7, 10, AG_TMP), ("jeq_imm", 7, 0, "allow"), b.add_imm(7, off["i_ino"]),
            *_probe(V + O_B, 8, 7),                                               # b = el inodo (para el aviso)
            "ag_done",
        ]
    if hook == "userns":
        return [b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, V + O_A),
                b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_dw(10, 0, V + O_B)]   # b = el último tgid
    raise ValueError(hook)


def classify(fds: dict, lu_slot: int, cls_reg: int = 9) -> list:
    """Instrucciones que dejan en `cls_reg` la clase de quien llama (ver CLS_*), con su loginuid ya en [lu_slot].
    Usa r0-r5, r8 y los huecos SCRATCH/SC3 de la pila. Los mapas: `marked` (tgid que escaló sin razón), `sessions` (id
    de la sesión, cgroup de nivel 3, que se hizo root con su/sudo autenticado), `nonadmins` (loginuid comprobado que no
    administra), `admins` (loginuid que administra → id de su user-<uid>.slice) y `slices` (cada uid con sesión → id
    de su slice).

    El orden importa (tercera ronda de la revisión 0.1.2): lo marcado manda; sin loginuid, servicio; una sesión que se
    hizo root con un su/sudo autenticado es de administración ANTES de mirar la lista de «no administra» (S6/O1: en un
    Debian sin sudo se administra con `su -` desde una cuenta que no está en ningún grupo); quien administra, dentro de
    su slice; y un loginuid que no se sabe clasificar solo es «desconocido» dentro de su propia user-<lu>.slice: fuera,
    es un servicio que escribió un loginuid cualquiera (S5: 1, o un uid que no existe)."""
    return [
        b.mov_imm(cls_reg, CLS_UNKNOWN),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, SCRATCH),
        b.ld_map_fd(1, fds["marked"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "c_nonadmin"),
        b.ldx_dw(2, 10, lu_slot), b.mov_imm(3, -1), b.rsh_imm(3, 32),
        ("jeq_reg", 2, 3, "c_service"),                                    # sin loginuid: un servicio
        b.mov_imm(1, 3), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, SC3),
        b.ld_map_fd(1, fds["sessions"]), b.mov_reg(2, 10), b.add_imm(2, SC3), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "c_admin"),                                      # una sesión que se hizo root autenticada
        b.ldx_dw(2, 10, lu_slot), b.stx_w(10, 2, SCRATCH),
        b.ld_map_fd(1, fds["nonadmins"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "c_nonadmin"),
        b.ld_map_fd(1, fds["admins"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "c_slice"),
        b.ldx_dw(8, 0, 0),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP),
        ("jeq_reg", 0, 8, "c_admin"),                                      # dentro de su propia slice
        ("ja", "c_service"),                                               # administra, pero FUERA de su slice (S5)
        "c_slice",
        *([b.ld_map_fd(1, fds["slices"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, "c_service"),                                 # sin sesión suya: un loginuid escrito
           b.ldx_dw(8, 0, 0),
           b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP),
           ("jeq_reg", 0, 8, "c_done")] if "slices" in fds else []),       # en su slice: desconocido de verdad
        *([("ja", "c_service")] if "slices" in fds else [("ja", "c_done")]),
        "c_service",
        b.mov_imm(cls_reg, CLS_SERVICE), ("ja", "c_done"),
        "c_nonadmin",
        b.mov_imm(cls_reg, CLS_NONADMIN), ("ja", "c_done"),
        "c_admin",
        b.mov_imm(cls_reg, CLS_ADMIN),
        "c_done",
    ]


def program(hook: str, off: dict, fds: dict, task_btf: bool = True) -> bytes:
    """El programa de un gancho. Común a todos: quién (tgid, cuenta, loginuid, unidad o sesión, nombre, nacimiento), su
    clase (`classify`), la decisión (solo con la política en «enforce» para ese gancho: se niega a quien se COMPROBÓ que
    no administra y, en los ganchos de credenciales, a los servicios), el registro en `log` y el contador. Sin
    bpf_get_current_task_btf (< 5.11) no hay loginuid ni clase: solo se apunta."""
    if hook == "bpfask":                                 # solo abre y cierra la nota de una carga: ni decide ni apunta
        return bpfasks.ask_program(off, fds)
    kind = KIND[hook]
    lu = off.get("loginuid") if task_btf else None
    bit = F_ENFORCE[hook]
    out = [b.mov_reg(6, 1), *_filter(hook, off, fds), *_zero(hook)]
    out += _loginuid(lu, off if task_btf else None)
    if hook == "agent":
        # el propio dueño usa su agente: por su loginuid (también a través de sudo) o, SOLO sin loginuid (sus servicios
        # de usuario), por su cuenta. Verificación final (N2): root de una sesión que no administra hacía setuid(<dueño>)
        # y se conectaba sin rastro; con un loginuid distinto del dueño, se apunta (y se niega si el modo lo pide)
        out += [b.ldx_dw(2, 10, V + O_LU), b.ldx_dw(3, 10, V + O_A), ("jeq_reg", 2, 3, "allow"),
                b.mov_imm(4, -1), b.rsh_imm(4, 32), ("jne_reg", 2, 4, "ag_session"),
                b.call(b.HELPER_UID_GID), _lsh(0, 32), b.rsh_imm(0, 32),
                b.ldx_dw(3, 10, V + O_A), ("jeq_reg", 0, 3, "allow"),
                "ag_session"]
    out += classify(fds, V + O_LU) if lu is not None else [b.mov_imm(9, CLS_UNKNOWN)]
    if hook in UNPROVEN_HOOKS and lu is not None and "unproven" in fds:
        out += [("jne_imm", 9, CLS_UNKNOWN, "proven"), b.ldx_dw(2, 10, V + O_LU), b.stx_w(10, 2, SCRATCH),
                b.ld_map_fd(1, fds["unproven"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "proven"), b.mov_imm(9, CLS_UNPROVEN), "proven"]
    if hook == "memdev" and lu is not None and _ks._lock_ready(off, fds):
        out += _ks.lock_class(V + O_LU, 9, CLS_SERVICE, CLS_UNKNOWN, CLS_UNIT)
    if hook in _ks.FILTERS:
        # verificación de 5e578fe: una excepción de kshield vale para un servicio o un administrador (sin registro),
        # nunca para quien no administra (para él sigue la política); sin clase (< 5.11), como antes
        out += [b.ldx_dw(1, 10, _ks.P), b.and_imm(1, _ks.PX_EXEMPT), ("jeq_imm", 1, 0, "px_no"),
                *([("jne_imm", 9, CLS_NONADMIN, "allow")] if lu is not None else [("ja", "allow")]),
                "px_no", *(_ks.copy_verdict(off, fds) if hook == "memexec" else [])]
        if hook in unitpowers.HOOKS:   # un poder por unidad es cosa de servicios: lo de una sesión ni se apunta
            out += [b.ldx_dw(1, 10, _ks.P), b.and_imm(1, _ks.PX_SVC), ("jeq_imm", 1, 0, "px_svc"),
                    *([("jeq_imm", 9, CLS_NONADMIN, "px_svc")] if hook in rareasks.HOOKS and lu is not None else []),
                    *([("jne_imm", 9, CLS_SERVICE, "allow")] if lu is not None else [("ja", "allow")]), "px_svc"]
    # revisión 0.1.2, S17: userns_create lo apunta todo (2100 unshare en 484 ms barrían el registro LRU antes de leerlo y
    # se llevaban lo apuntado de los demás ganchos): va a su propio mapa, por cuenta (uid) y no por proceso
    log = fds["userns"] if hook == "userns" and "userns" in fds else fds["log"]
    who = [b.call(b.HELPER_UID_GID), _lsh(0, 32), b.rsh_imm(0, 32)] if log != fds["log"] else \
        [b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32)]
    out += [
        *who, b.mov_reg(8, 0),
        # 0.1.2 · lim-kernel: el tipo de registro de kshield lo deja su filtro en la pila (DK)
        b.ldx_dw(1, 10, _ks.DK) if hook in _ks.FILTERS else b.mov_imm(1, kind),
        _lsh(1, 32), _or_reg(1, 8),
        # un mismo proceso puede pedir varias cosas seguidas: cada una, su registro
        *([b.ldx_dw(2, 10, V + O_A), b.and_imm(2, rareasks.SLOTS - 1), _lsh(2, rareasks.PID_BITS), _or_reg(1, 2)]
          if hook in unitpowers.ASK_HOOKS else []),
        b.stx_dw(10, 1, KEY),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, V + O_KT),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, V + O_UG),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, V + O_CG),
        b.mov_reg(1, 10), b.add_imm(1, V + O_COMM), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.mov_imm(7, 0),                                                   # r7 = la decisión (0 dejar, 1 negar)
    ]
    if hook in CREDENTIAL_HOOKS and lu is not None:
        out += _fcap_exempt(off, fds)
    if hook in _ks.FILTERS:
        # 0.1.2 · lim-kernel: la política por clase la calculó el filtro (P: bit 1 << clase, ya con la de `state`
        # aplicada): negar = (P >> clase) & 1
        out += ([b.ldx_dw(7, 10, _ks.P), b.insn(0x7F, 7, 9), b.and_imm(7, 1)] if lu is not None else [])
    elif bit and lu is not None and (DENY_SESSIONS[hook] or DENY_SERVICES[hook]):
        out += [
            b.st_w(10, SCRATCH, 0),
            b.ld_map_fd(1, fds["state"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "record"),
            b.ldx_dw(2, 0, 0), b.and_imm(2, bit), ("jeq_imm", 2, 0, "record"),
        ]
        if DENY_SESSIONS[hook]:
            out += [*([("jeq_imm", 9, CLS_UNPROVEN, "sess")] if hook in UNPROVEN_HOOKS and "unproven" in fds else []),
                    ("jne_imm", 9, CLS_NONADMIN, "notsess"), "sess", b.mov_imm(7, 1), ("ja", "record"), "notsess"]
        if DENY_SERVICES[hook]:
            out += [("jne_imm", 9, CLS_SERVICE, "record"), b.mov_imm(7, 1)]
    out += [
        "record",
        *([("jne_imm", 7, DEC_DENY, "rec_dec"), b.mov_imm(1, DEC_KSTOP), ("ja", "rec_set"), "rec_dec",
           b.mov_reg(1, 7), "rec_set", b.mov_reg(2, 9), _lsh(2, 8), _or_reg(1, 2), b.stx_dw(10, 1, V + O_DEC)]
          if fds.get("_fentry") else
          [b.mov_reg(1, 9), _lsh(1, 8), _or_reg(1, 7),
           *([b.ldx_dw(2, 10, V + O_DEC), _or_reg(1, 2)] if hook in ("memopen", "mmapx") else []),
           b.stx_dw(10, 1, V + O_DEC)]),   # decisión | clase << 8
        *(unitpowers.once(fds, "allow") if hook == "memopen" else []),
        *(unitpowers.by_owner() if hook in ("memopen", "mmapx") else []),
        b.ld_map_fd(1, log), b.mov_reg(2, 10), b.add_imm(2, KEY), b.call(b.HELPER_MAP_LOOKUP),
        b.mov_imm(1, 1),
        ("jeq_imm", 0, 0, "fresh"),
        b.ldx_dw(1, 0, O_N), b.add_imm(1, 1),
        # de los guiones de una cuenta que lee un mismo programa, queda el primero: el suyo, y no los que carga después
        *([b.ldx_w(2, 10, KEY + 4), ("jne_imm", 2, unitpowers.POWERS["scriptw"][1], "fresh"), ("jne_imm", 7, 0, "fresh"),
           *(i for at in (O_BIRTH, O_B)
             for i in (b.ldx_dw(2, 0, at), b.ldx_dw(3, 10, V + at), ("jne_reg", 2, 3, "fresh"))),
           *(i for at in (O_A, O_COMM2, O_COMM2 + 8, O_DEC) for i in (b.ldx_dw(2, 0, at), b.stx_dw(10, 2, V + at)))]
          if hook == "memopen" and "script_runs" not in fds else []),
        "fresh",
        b.stx_dw(10, 1, V + O_N),
        b.ld_map_fd(1, log), b.mov_reg(2, 10), b.add_imm(2, KEY),
        b.mov_reg(3, 10), b.add_imm(3, V), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        b.st_w(10, SCRATCH, 0),
        b.ld_map_fd(1, fds["seq"]), b.mov_reg(2, 10), b.add_imm(2, SCRATCH), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "done"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "done",
        ("jne_imm", 7, DEC_DENY, "allow"),                                  # solo 1 niega (2: fcap aprendida)
        *([b.mov_imm(1, SIGSTOP), b.call(HELPER_SEND_SIGNAL), b.mov_imm(0, 0), b.exit_()] if fds.get("_fentry") else
          kept.refuse([b.mov_imm(0, -b.EPERM)], kept.POWER, kept.LISTED, [(9, CLS_NONADMIN)])),
        "allow",
        # 0.1.2 · lim-kernel (L1-3): lo que se deja pasar en setuid es la nueva identidad legítima del hilo (credforge)
        *(_ks.setuid_track(off, fds) if hook == "setuid" else []),
        b.mov_imm(0, 0),
        b.exit_(),
    ]
    return b.assemble(out)


def _fcap_exempt(off: dict, fds: dict) -> list:
    """Revisión 0.1.2, bloque 7 (O7): un programa con cap_setuid/cap_setgid de fichero APRENDIDO en la base (el
    selinux_child de SSSD ≥ 2.10 sin root: `%caps(cap_setuid,cap_setgid=p)` en su sssd.spec) no se niega ni se para: se
    apunta como DEC_FCAP y lo juzga privwatch (que ya lo da por justificado). Se reconoce por el inodo y el dispositivo
    de su ejecutable (current->mm->exe_file->f_inode), que el gate pone en el mapa `fcaps` tras comprobar él mismo la
    capacidad en el fichero; reescribirlo le quita la capacidad, y otro fichero es otro inodo. Sin los campos o sin el
    mapa, nada (se niega como hasta ahora).

    0.1.2 · lim-kernel (L1-7): la clave es la de kshield.exe_key, (inodo, s_dev, ctime): en btrfs los subvolúmenes
    comparten s_dev y cada uno numera sus inodos desde 256, así que otro fichero con el mismo número en otro subvolumen
    heredaba la exención; el ctime (nanosegundos del último cambio de metadatos: el propio setcap lo pone) los separa, y
    cualquier retoque de root (chmod, un enlace, otro setcap) la invalida hasta que el gate la vuelva a comprobar."""
    if "fcaps" not in fds or any(off.get(f) is None for f in FCAP_FIELDS):
        return []
    return [
        *_ks.exe_key(off, _ks.EK, "nofcap"),
        b.ld_map_fd(1, fds["fcaps"]), b.mov_reg(2, 10), b.add_imm(2, _ks.EK), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "nofcap"),
        b.mov_imm(7, DEC_FCAP), ("ja", "record"),
        "nofcap",
    ]


def _loginuid(lu: int | None, off: dict | None = None) -> list:
    """[V+O_LU] = loginuid de quien llama (u32; UNSET si no hay sesión o no se puede leer) y [V+O_BIRTH] = el
    nacimiento de su proceso (group_leader->start_boottime, ns desde el arranque): con él, el gate comprueba que el pid
    que para es el mismo (revisión 0.1.2, S11: el comm del hilo se cambia con prctl)."""
    if lu is None:
        return [b.mov_imm(1, -1), b.rsh_imm(1, 32), b.stx_dw(10, 1, V + O_LU)]
    out = [b.call(HELPER_CURRENT_TASK_BTF), b.mov_imm(1, -1), b.rsh_imm(1, 32), ("jeq_imm", 0, 0, "lu"),
           b.mov_reg(5, 0), b.ldx_w(1, 0, lu)]
    if off and off.get("group_leader") is not None and off.get("start_boottime") is not None:
        out += [b.ldx_dw(2, 5, off["group_leader"]), ("jeq_imm", 2, 0, "lu"),
                b.ldx_dw(2, 2, off["start_boottime"]), b.stx_dw(10, 2, V + O_BIRTH)]
    return out + ["lu", b.stx_dw(10, 1, V + O_LU)]


def decode(key: bytes, value: bytes) -> dict:
    k = struct.unpack("<Q", key)[0]
    n, kt, ug, lu, cg, a, bb, dec, birth = struct.unpack_from("<QQQQQQQQQ", value)
    name = KIND_NAME.get(k >> 32, "?")
    pids = (1 << rareasks.PID_BITS) - 1 if name in (*unitpowers.ASKS, "scriptw") else 0xFFFFFFFF
    return {"hook": name, "pid": int(k & pids), "n": int(n), "ktime": int(kt),
            "uid": int(ug & 0xFFFFFFFF), "gid": int(ug >> 32), "loginuid": None if lu in (UNSET, 0xFFFFFFFFFFFFFFFF)
            else int(lu), "cg2": int(cg), "a": int(a), "b": int(bb), "denied": (dec & 0xFF) == DEC_DENY,
            **({"fcap": True} if (dec & 0xFF) == DEC_FCAP else {}),
            **({"kstopped": True} if (dec & 0xFF) == DEC_KSTOP else {}),
            "class": CLASS_NAME.get((dec >> 8) & 0xFF, "unknown"), "birth_ns": int(birth),
            **({"unproven": True} if (dec >> 8) & 0xFF == CLS_UNPROVEN else {}),
            **({"owner": int(dec >> 16 & 0xFFFFFFFF), "fmode": int(dec >> 48 & 0o7777)}
               if KIND_NAME.get(k >> 32) == "scriptw" else {}),
            "comm": value[O_COMM:O_COMM + 16].split(b"\0", 1)[0].decode("utf-8", "replace"),
            "comm2": value[O_COMM2:O_COMM2 + 16].split(b"\0", 1)[0].decode("utf-8", "replace")}


# ── el gestor (en arx-gate) ──────────────────────────────────────────────────
FCAPS_MAX = 256
CAP_SETGID, CAP_SETUID = 6, 7
# tercera ronda (punto 3): los grupos que valen lo que root, resueltos por nombre en este host al cargar (y cada 30 s)
SENSITIVE_GROUP_NAMES = ("disk", "docker", "shadow", "sudo", "wheel", "adm", "admin")
SGIDS_MAX = 64
LOCK_SLACK_NS = 500_000_000


def sensitive_gids() -> list[int]:
    """El 0 y los gid de disk, docker, shadow, sudo, wheel, adm y admin aquí, en orden: su posición es el bit de la
    máscara que apunta setgroups."""
    import grp
    out = {0}
    for name in SENSITIVE_GROUP_NAMES:
        try:
            out.add(grp.getgrnam(name).gr_gid)
        except (KeyError, OverflowError):
            continue
    return sorted(out)[:SGIDS_MAX]


def fcap_setid(raw: bytes | None) -> bool:
    """¿El atributo security.capability (vfs_cap_data v2/v3) da cap_setuid o cap_setgid en el conjunto permitido?"""
    if not raw or len(raw) < 20:
        return False
    magic, perm_lo = struct.unpack_from("<II", raw)
    if magic & 0xFF000000 not in (0x02000000, 0x03000000):
        return False
    return bool(perm_lo & ((1 << CAP_SETUID) | (1 << CAP_SETGID)))


def own_mountinfo() -> str:
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read()
    except OSError:
        return ""


@functools.lru_cache(maxsize=2)
def _mounted(mountinfo: str) -> tuple[tuple[str, int], ...]:
    """(dónde, s_dev) de cada línea. El mismo texto se pregunta por cada fichero: se interpreta una vez."""
    out = []
    for line in textlines(mountinfo):
        parts = line.split()
        if len(parts) < 5 or ":" not in parts[2]:
            continue
        try:
            ma, mi = (int(x) for x in parts[2].split(":"))
        except ValueError:
            continue
        out.append((parts[4].replace("\\040", " "), kernel_dev(ma, mi)))
    return tuple(out)


def sb_dev(path: str, mountinfo: str | None = None) -> int | None:
    """El s_dev del superbloque donde vive `path` (MKDEV del núcleo: mayor << 20 | menor), de /proc/self/mountinfo: en
    btrfs, stat() da el dispositivo del subvolumen y no el del superbloque."""
    best, dev = -1, None
    for mp, on in _mounted(own_mountinfo() if mountinfo is None else mountinfo):
        if (path == mp or path.startswith(mp.rstrip("/") + "/")) and len(mp) >= best:   # (el de encima, el último)
            best, dev = len(mp), on
    if dev is None:
        try:
            st = os.stat(path)
            dev = kernel_dev(os.major(st.st_dev), os.minor(st.st_dev))
        except (OSError, AttributeError):
            return None
    return dev


def fcap_keys(paths, getxattr=None, mountinfo: str | None = None, seen: dict | None = None) -> set[bytes]:
    """Las claves del mapa `fcaps`, comprobadas aquí (en el gate) y no creídas: ruta absoluta, fichero regular de root
    que ni el grupo ni otros pueden escribir, y con cap_setuid o cap_setgid en su atributo ahora mismo. `seen` ({ruta: (cómo
    estaba, su clave)}, de quien pregunta cada segundo): el que sigue igual, con su mismo ctime, no se comprueba otra vez; los
    atributos y los permisos no cambian sin él."""
    getxattr = getxattr or getattr(os, "getxattr", None)
    out = set()
    if getxattr is None:
        return out
    for p in list(paths or [])[:FCAPS_MAX]:
        if not isinstance(p, str) or not p.startswith("/"):
            continue
        try:
            st = os.stat(p)
            same = statsig.sig(st)           # recién cambiado no es igual a nada: se comprueba hasta que se asienta
            if seen is not None and p in seen and seen[p][0] == same:
                out.add(seen[p][1])
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                continue
            if not fcap_setid(getxattr(p, "security.capability")):
                continue
        except OSError:
            continue
        key = _ks.exe_key_of(p, mountinfo)   # L1-7: (inodo, s_dev, ctime), la misma que calcula el núcleo
        if key is not None and _ks.key_is(key, st):          # la de lo comprobado: si cambió entre medias, la vuelta siguiente
            out.add(key)
            if seen is not None:
                if len(seen) > 2 * FCAPS_MAX:
                    seen.clear()
                seen[p] = (same, key)
    return out


def refresh_fcaps(maps, paths, shield=None, seen: dict | None = None) -> None:
    """`fcaps` al día. Lo que el núcleo quitó porque su fichero iba a cambiar (kshield.exe_changed_program) se comprueba otra
    vez, y si algo cambia mientras se comprueba, también."""
    for _ in range(3):
        at = shield.changes() if shield is not None else None
        if seen and at != maps.fcaps_at:
            seen.clear()
        maps.set_fcaps(fcap_keys(paths, seen=seen), at)
        if shield is None or shield.changes() == at:
            return


class SessionMaps:
    """Los mapas que dicen quién administra, compartidos por kguard y por la carga de BPF de modguard (revisión 0.1.2,
    bloque 3). Los mantiene el gate en cuanto aparece una user-<uid>.slice (y cada loginuid que ve en un registro),
    sin fichero que otro pueda editar (S8): con lo que sabe él sin lanzar nada y lo que le dice el guardián
    (Accounts)."""

    def __init__(self):
        self.fds: list[int] = []
        try:
            self.marked_fd = self._map(4, 4, 4096, b"arx_kc_marked")
            self.nonadmins_fd = self._map(4, 4, MAX_ADMINS, b"arx_kc_nonadm")
            self.admins_fd = self._map(4, 8, MAX_ADMINS, b"arx_kc_admins")
            self.sessions_fd = self._map(8, 4, 1024, b"arx_kc_sess")
            self.slices_fd = self._map(4, 8, MAX_ADMINS, b"arx_kc_slices")
            self.unproven_fd = self._map(4, 4, MAX_ADMINS, b"arx_kc_unprov")
            self.fcaps_fd = self._map(24, 4, FCAPS_MAX, b"arx_kc_fcaps")   # L1-7: kshield.exe_key
        except BaseException:
            self.close()
            raise
        self.admins: dict[int, int] = {}
        self.nonadmins: set[int] = set()
        self.unproven: set[int] = set()
        self.sessions: set[int] = set()
        self.marked: set[int] = set()
        self.fcaps: set[bytes] = set()
        self.fcaps_at: int | None = None          # ShieldMaps.changes() de cuando se calcularon
        self.slices: dict[int, int] = {}

    def _map(self, k: int, v: int, n: int, name: bytes) -> int:
        fd = b.map_create(k, v, n, name)
        self.fds.append(fd)
        return fd

    def fds_dict(self) -> dict:
        return {"marked": self.marked_fd, "nonadmins": self.nonadmins_fd, "admins": self.admins_fd,
                "sessions": self.sessions_fd, "fcaps": self.fcaps_fd, "slices": self.slices_fd,
                "unproven": self.unproven_fd}

    def set_fcaps(self, keys, at: int | None = None) -> None:
        """Las claves (kshield.exe_key: inodo, s_dev y ctime) de los programas con capacidades de fichero aprendidas
        (bloque 7, L1-7)."""
        want = {bytes(k) for k in list(keys)[:FCAPS_MAX] if isinstance(k, (bytes, bytearray)) and len(k) == 24}
        for k in self.fcaps - want:
            b.map_delete(self.fcaps_fd, k)
        if at is not None and at != self.fcaps_at:        # el núcleo quitó alguna: se escriben todas
            self.fcaps, self.fcaps_at = set(), at
        for k in want - self.fcaps:
            b.map_update(self.fcaps_fd, k, struct.pack("<I", 1))
        self.fcaps = want

    def set_slices(self, slices: dict[int, int]) -> None:
        """Cada uid con una user-<uid>.slice → el id de su cgroup (S5: «desconocido» solo dentro de la suya)."""
        want = {int(u): int(cg) for u, cg in list(slices.items())[:MAX_ADMINS]}
        for u in [u for u in self.slices if u not in want]:
            b.map_delete(self.slices_fd, struct.pack("<I", u))
        for u, cg in want.items():
            if self.slices.get(u) != cg:
                b.map_update(self.slices_fd, struct.pack("<I", u), struct.pack("<Q", cg))
        self.slices = want

    def set_accounts(self, admins: dict[int, int], nonadmins, slices: dict[int, int] | None = None, unproven=()) -> None:
        """admins: uid → id del cgroup de su user-<uid>.slice (1 si no tiene sesión); nonadmins: los comprobados;
        slices: las de todas las cuentas con sesión (si se dan); unproven: las que siguen sin poder comprobarse."""
        if slices is not None:
            self.set_slices(slices)
        want = {int(u): int(cg) for u, cg in list(admins.items())[:MAX_ADMINS]}
        for u in [u for u in self.admins if u not in want]:
            b.map_delete(self.admins_fd, struct.pack("<I", u))
        for u, cg in want.items():
            if self.admins.get(u) != cg:
                b.map_update(self.admins_fd, struct.pack("<I", u), struct.pack("<Q", cg))
        self.admins = want
        self._set(self.nonadmins_fd, self.nonadmins, {int(u) for u in list(nonadmins)[:MAX_ADMINS]} - set(want), "<I")
        self.nonadmins = {int(u) for u in list(nonadmins)[:MAX_ADMINS]} - set(want)
        lost = {int(u) for u in list(unproven)[:MAX_ADMINS]} - set(want) - self.nonadmins
        self._set(self.unproven_fd, self.unproven, lost, "<I")
        self.unproven = lost

    def set_sessions(self, cgroup_ids) -> None:
        want = {int(c) for c in list(cgroup_ids)[:1024] if c}
        self._set(self.sessions_fd, self.sessions, want, "<Q")
        self.sessions = want

    def set_marked(self, tgids) -> None:
        want = {int(t) for t in list(tgids)[:4096] if t}
        self._set(self.marked_fd, self.marked, want, "<I")
        self.marked = want

    @staticmethod
    def _set(fd: int, cur: set, want: set, fmt: str) -> None:
        for k in cur - want:
            b.map_delete(fd, struct.pack(fmt, k))
        for k in want - cur:
            b.map_update(fd, struct.pack(fmt, k), struct.pack("<I", 1))

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


class Accounts:
    """Quién administra (admins.account_is_admin) para cada uid con una user-<uid>.slice y para cada loginuid que
    aparece en un registro. Se repite cuando cambian passwd, group, sudoers, doas.conf o la regla de pam_wheel de su;
    nunca con una caché por tiempo (revisión 0.1.2, O1).

    En el guardián, completo (con `sudo -n -l -U`, en segundo plano). En el gate (`local_only`, revisión 0.1.2,
    gatefix) sin lanzar ningún proceso: el gate no puede preguntar a sudo (sin CAP_SETUID, ver admins) y lanzaba uno cada
    2 s que fallaba siempre, nunca se guardaba (None) y abría /etc/sudoers, que el propio gate retiene con
    FAN_OPEN_PERM. Allí cuenta lo que calcula el guardián y le pasa por su socket (`tell`), y por su cuenta lo
    inmediato (uid 0, grupos, doas, pam_wheel), para que la primera orden de una sesión nueva de administración no
    espere al guardián. Lo inmediato que dice «administra» manda sobre un «no administra» del guardián (puede venir de
    antes de un cambio de grupos: nunca se niega a quien quizá administra), y lo del guardián caduca a los TOLD_TTL_S
    sin noticias suyas (lo manda al menos cada minuto): un guardián parado no deja veredictos viejos en el núcleo. Lo
    que siga sin saberse no se vuelve a preguntar por tiempo: solo cuando cambia algo de lo que lo decide, llega lo
    del guardián o caduca.

    0.1.3: con `past` (el gate), lo que nadie contesta se completa con lo último que se supo (lastknown): se vuelve a
    mirar cada lastknown.AGAIN_S, `unproven` son las que siguen sin saberse, y a NSS, si no es solo de ficheros, le
    pregunta un hilo aparte."""
    SOURCES = ("/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d", "/etc/doas.conf", "/etc/pam.d/su")

    def __init__(self, cgroup_root: str = b.CGROUP_ROOT, judge=None, local_only: bool = False, past=None):
        self.root = cgroup_root
        self.judge = judge or _account_is_admin
        self.local_only = local_only
        self.known: dict[int, bool | None] = {}
        self.sig = None
        self.seen: set[int] = set()
        self.past, self.asker = past, None
        self.unproven: set[int] = set()
        self.told: dict[int, bool] = {}           # lo que dijo el guardián: uid → administra
        self.watch = None            # la vigilancia de las sesiones del hilo que pregunta (SliceWatch)
        self.slices_kept: tuple[float, dict[int, int]] | None = None
        self._told_next: dict[int, bool] | None = None
        self._told_seen = 0.0                     # monotonic de la última vez que habló (aunque dijera lo mismo)
        self._told_lock = threading.Lock()

    def tell(self, admins, nonadmins) -> bool:
        """Lo que calculó el guardián (con sudo, grupos, doas y pam_wheel). Lo toma la siguiente vuelta de `refresh`
        (otro hilo: aquí solo se deja). ¿Es distinto de lo último?"""
        told: dict[int, bool] = {}
        for u in list(nonadmins or ())[:MAX_ADMINS]:
            if _uid_ok(u):
                told[int(u)] = False
        for u in list(admins or ())[:MAX_ADMINS]:
            if _uid_ok(u):
                told[int(u)] = True   # si viniera en las dos, administra (nunca negar a quien quizá administra)
        told.pop(0, None)             # root administra siempre
        with self._told_lock:
            self._told_seen = time.monotonic()
            if told == (self._told_next if self._told_next is not None else self.told):
                return False
            self._told_next = told
        return True

    def _signature(self) -> tuple:
        """La de statsig.settling: al cambiar uno se decide, y otra vez cuando se asienta (nada caduca aquí por tiempo)."""
        return tuple((p, statsig.settling_at(p)) for p in self.SOURCES)

    def pending(self) -> bool:
        """¿Tiene `refresh` algo que hacer aunque ningún fichero de SOURCES haya cambiado? Lo que dijo el guardián y aún
        no se ha tomado, lo suyo que caduca, un uid visto por el que no se ha preguntado, o uno sin respuesta que se
        vuelve a preguntar (fuera del gate)."""
        with self._told_lock:
            if self._told_next is not None or (self.told and time.monotonic() - self._told_seen > TOLD_TTL_S):
                return True
        if self.asker is not None and self.asker.fresh:
            return True                           # el hilo de NSS contestó
        return not self.seen <= self.known.keys() or (not self.local_only and None in self.known.values())

    def slices(self) -> dict[int, int]:
        """{uid: id del cgroup de su user-<uid>.slice} de las sesiones de ahora, desde la copia del árbol
        (selfprotect._cg_entries): un montaje encima de user.slice no decide qué id va al núcleo. Con la vigilancia del
        gate puesta (`watch`: SliceWatch), se recorre cuando ella dice que algo apareció o se fue, y cada SLICES_FULL_S."""
        from arx.modules import selfprotect
        watch, now, kept = self.watch, time.monotonic(), self.slices_kept
        if watch is not None and not watch.changed() and kept is not None and 0 <= now - kept[0] < SLICES_FULL_S:
            return dict(kept[1])
        out = {}
        self.slices_kept = None
        try:
            for name, isdir, ino in selfprotect._cg_entries(os.path.join(self.root, "user.slice")):
                m = re.fullmatch(r"user-(\d+)\.slice", name)
                if m and isdir:
                    out[int(m.group(1))] = ino
            self.slices_kept = (now, dict(out))
        except OSError:
            pass
        return out

    def refresh(self, extra=()) -> tuple[dict[int, int], set[int], bool]:
        """(administradores con el id de su slice, los que no administran, ¿cambió algo?)."""
        sig = self._signature()
        if sig != self.sig:
            self.sig = sig
            self.known.clear()
            if self.past is not None:
                self.past.local.read()
            try:
                from arx.modules import admins
                admins.invalidate()
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._told_lock:
            told, self._told_next = self._told_next, None
            seen = self._told_seen
        if told is None and self.told and now - seen > TOLD_TTL_S:
            told = {}            # el guardián lleva minutos sin hablar: lo suyo caduca (vuelve lo que se sabe aquí)
        if told is not None and told != self.told:
            self.told = told
            self.known.clear()   # lo del guardián cambió: se vuelve a decidir todo (barato: lo guardado)
        slices = self.slices()
        changed = slices != getattr(self, "last_slices", None)
        self.last_slices = slices
        asked = self.__dict__.setdefault("asked", {})
        asig, end = None, time.monotonic() + lastknown.ASK_WAIT_S
        retry = None if self.local_only else UNKNOWN_RETRY_S
        for uid in set(slices) | {int(u) for u in extra if u is not None} | self.seen | set(self.told):
            late = self.past is not None and uid in self.known and (
                (self.asker is not None and uid in self.asker.fresh) or
                (self.known[uid] is None and uid in slices and self.past.again(uid)))
            if not late and uid in self.known and (self.known[uid] is not None or retry is None
                                                   or now - asked.get(uid, -1e9) < retry):
                continue
            asked[uid] = now
            if self.told.get(uid) is True:
                value = True
            else:
                if self.judge is _account_is_admin:
                    # admins.py de contención-identidad: sin esperar a sudo (block=False: lo guardado, o lo pregunta en
                    # segundo plano y contesta None mientras tanto); la firma de sudoers & co., una vez por vuelta. En
                    # el gate (local_only), sin sudo y sin hilo: nada que esperar
                    if asig is None:
                        from arx.modules import admins
                        asig = admins.signature()
                    value = self._from_nss(uid, asig, end) if self.past is not None and admins.network_sources() else \
                            (_account_is_admin(uid, sig=asig, block=True, use_sudo=False) if self.local_only
                             else _account_is_admin(uid, sig=asig, block=False))
                else:
                    value = self.judge(uid)
                if value is not True and uid in self.told:
                    value = self.told[uid]   # lo de aquí que dice «administra» manda; si no, lo del guardián
            if uid not in self.known or self.known[uid] != value:
                changed = True
            self.known[uid] = value
        self.seen |= set(slices) | {int(u) for u in extra if u is not None}
        known = self.known
        if self.past is not None:
            if self.asker is not None:
                self.past.note_gids(self.asker.found)
            known, before = self.past.settle(self.known, slices), (self.__dict__.get("settled"), self.unproven)
            self.settled, self.unproven = known, self.past.unproven
            changed = changed or before != (known, self.unproven)
            self.past.save()
        # sin sesión abierta, 1 (ningún cgroup de nivel 2 tiene ese id): la cuenta administra pero ese proceso no está
        # en su slice, así que cuenta como servicio (un loginuid escrito por un servicio no lo hace administrador)
        admins_ = {u: slices.get(u, 1) for u, yes in known.items() if yes}
        nonadmins = {u for u, yes in known.items() if yes is False}
        return admins_, nonadmins, changed

    def _from_nss(self, uid: int, sig: tuple, end: float) -> bool | None:
        """Lo que dice NSS de una cuenta, preguntado en su hilo (lastknown.Asker): se le espera hasta `end`, y si no, su
        respuesta la toma otra vuelta."""
        from arx.modules import admins
        if uid == 0 or self.past.local.administers(uid):
            return True
        if self.asker is None:
            self.asker = lastknown.Asker(lambda u, s: _account_is_admin(u, sig=s, block=True, use_sudo=False),
                                         admins.admin_gids)
        if not self.asker.ready(uid, sig):
            self.asker.ask(uid, sig)
        return self.asker.value(uid, end - time.monotonic())[1]


IN_CLOSE_WRITE, IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE, IN_DELETE, IN_DELETE_SELF, IN_MOVE_SELF = \
    0x8, 0x40, 0x80, 0x100, 0x200, 0x400, 0x800
IN_Q_OVERFLOW, IN_IGNORED = 0x4000, 0x8000
SLICES_FULL_S = 300.0   # con la vigilancia puesta y callada, user.slice se recorre entera otra vez cada 5 min
WATCH_AGAIN_S = 5.0     # sin poder vigilar user.slice (aún no existe, o se quitó), se vuelve a intentar
SLICE_WATCH = (b.CGROUP_ROOT + "/user.slice", "/run/systemd/users")


PROGS_AGAIN_S = 300.0   # el programa de cada enlace, leído otra vez aunque su descriptor no pueda cambiar de programa


class SliceWatch:
    """Verificación final (O1): una sesión nueva se comprueba al aparecer, no en la vuelta siguiente. inotify en la
    user.slice del cgroup (aparece user-<uid>.slice) y en /run/systemd/users (logind escribe <uid>): la primera orden
    de un administrador (también uno de LDAP) llega con su cuenta ya comprobada. Sin inotify, espera sin más."""

    def __init__(self, paths=SLICE_WATCH):
        self.fd = -1
        self.paths = tuple(paths)
        self.wds: dict[int, str] = {}     # vigilancia → su ruta
        self.moved = True                 # ¿pudo cambiar lo de user.slice desde la última vez que se recorrió?
        self.tried = self.set_at = time.monotonic()
        self.poller = None
        try:
            self.libc = ctypes.CDLL(None, use_errno=True)
            fd = self.libc.inotify_init1(0o4000 | 0o2000000)   # IN_NONBLOCK | IN_CLOEXEC
            if fd < 0:
                return
            self.fd = fd
            for p in self.paths:
                self._add(p)
            if not self.wds:
                self.close()
                return
            self.poller = select.poll()
            self.poller.register(fd, select.POLLIN)
        except (OSError, AttributeError):
            self.close()

    def _add(self, path: str) -> None:
        """Vigila `path`; la del árbol de cgroups, por su descriptor de la copia de Arx (selfprotect._cg_opendir): lo
        que se vigila es esa carpeta, no lo que alguien monte encima de la ruta."""
        fd, at = None, path
        if path.startswith(b.CGROUP_ROOT + "/"):
            from arx.modules import selfprotect
            try:
                fd = selfprotect._cg_opendir(path)
            except OSError:
                return
            at = f"/proc/self/fd/{fd}"
        try:
            wd = self.libc.inotify_add_watch(self.fd, os.fsencode(at), IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE |
                                             IN_DELETE | IN_MOVED_FROM | IN_DELETE_SELF | IN_MOVE_SELF)
        finally:
            if fd is not None:
                os.close(fd)
        if wd >= 0:
            self.wds[wd] = path

    def _again(self) -> None:
        """Vuelve a poner cada vigilancia sobre la carpeta que hay ahora en su ruta. inotify va por inodo: si es la
        misma, da la misma vigilancia; si se quitó y se creó otra, una nueva, y la de antes se retira."""
        had, self.wds = self.wds, {}
        for p in self.paths:
            self._add(p)
        for wd in had.keys() - self.wds.keys():
            self.libc.inotify_rm_watch(self.fd, wd)
        if had != self.wds:
            self.moved = True

    def changed(self) -> bool:
        """¿Hay que recorrer user.slice? Sí si llegó algo desde la última vez que se preguntó, o si no se la está
        vigilando. Se pregunta antes de recorrerla: lo que llegue entre medias, para la siguiente. Con algo nuevo, y cada
        SLICES_FULL_S, se comprueba que lo vigilado sigue siendo lo que hay en su ruta: cgroupfs no avisa de que quitaron
        la propia carpeta (la user.slice de la última sesión), pero lo de /run/systemd/users sí llega."""
        now = time.monotonic()
        if self.fd >= 0 and (self.moved or now - self.set_at >= SLICES_FULL_S):
            self.set_at = now
            self._again()
        if self.paths[0] not in self.wds.values():
            self.moved = False
            if self.fd >= 0 and now - self.tried >= WATCH_AGAIN_S:
                self.tried = now
                self._add(self.paths[0])
            return True
        was, self.moved = self.moved, False
        return was

    def quiet(self) -> bool:
        """¿Está vigilada user.slice y no ha llegado nada desde la última vez que se recorrió? (`changed`, sin tomarlo)."""
        return self.fd >= 0 and not self.moved and self.paths[0] in self.wds.values() and \
            time.monotonic() - self.set_at < SLICES_FULL_S

    def wait(self, timeout: float) -> set[int]:
        """Espera hasta `timeout`; devuelve los uid de las sesiones que aparecieron."""
        if self.fd < 0:
            time.sleep(timeout)
            return set()
        try:
            if not self.poller.poll(timeout * 1000):
                return set()
            data = os.read(self.fd, 65536)
        except (OSError, ValueError):
            self.moved = True
            return set()
        self.moved = True
        out, off = set(), 0
        while off + 16 <= len(data):
            wd, mask, _cookie, n = struct.unpack_from("iIII", data, off)
            if mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF):
                self.wds.pop(wd, None)
            name = data[off + 16:off + 16 + n].split(b"\0", 1)[0].decode("ascii", "replace")
            m = re.fullmatch(r"(?:user-)?(\d+)(?:\.slice)?", name)
            if m and mask & (IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE):
                out.add(int(m.group(1)))
            off += 16 + n
        return out

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


UNKNOWN_RETRY_S = 2.0   # lo que aún no se sabe se vuelve a mirar (en la caché de admins: sin coste)
TOLD_TTL_S = 240.0      # lo que dijo el guardián, sin noticias suyas en 4 min, caduca (lo manda al menos cada minuto)


def _account_is_admin(uid: int, sig: tuple | None = None, block: bool = True, use_sudo: bool = True) -> bool | None:
    """admins.account_is_admin (contención-identidad: grupos por NSS también de sssd/LDAP, pam_wheel, doas y
    `sudo -n -l -U`, y solo concesiones equivalentes a root: ALL o una shell). None: no se puede decidir."""
    import pwd
    try:
        name = pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError):
        return None
    try:
        from arx.modules import admins
        return admins.account_is_admin(name, uid, block=block, sig=sig, use_sudo=use_sudo)
    except Exception:  # noqa: BLE001
        return None


def _uid_ok(u) -> bool:
    return isinstance(u, int) and not isinstance(u, bool) and 0 <= u < UNSET


class KernelCover:
    """Los programas y sus mapas. Construirlo puede lanzar BpfError (sin LSM bpf, sin BTF). Lo que un núcleo no tiene
    (userns_create antes de 6.1) se queda fuera, y `loaded`/`why`/`modes` lo dicen."""

    def __init__(self, btf_path: str = b.BTF_PATH, hooks=None, maps: SessionMaps | None = None, lineage=None):
        self.off = offsets(b.kernel_btf(btf_path))
        self.fds: list[int] = []
        self.shield = None                       # 0.1.2 · lim-kernel: los mapas propios de kshield
        self.copies: sealedcopy.Answers | None = None   # quien compara la copia sellada de un runtime si el núcleo no puede
        self.lineage = lineage                   # y los del linaje (credexp, compartidos con sus tracepoints)
        self.extra_flags = 0                     # F_STRICT_SVC / F_DEVMEM_SVC (set_shield_flags)
        self.loaded: dict[str, bool] = {}
        self.why: dict[str, str] = {}
        self.wants_lineage: set = set()
        self.modes: dict[str, str] = {}          # gancho → «full» o «nolu» (sin loginuid: solo apunta)
        # revisión de kshieldfix (T1): los ganchos que cargaron en un reintento porque el verificador rechazó la
        # variante completa ({gancho: motivo}). Los caminos previstos (setgroups por fentry sin task_fix_setgroups, memexec
        # y mmapx sin el resumen del núcleo) no van aquí
        self.retried: dict[str, str] = {}
        self.task_btf = self.off.get("loginuid") is not None
        self.own_maps = maps is None
        try:
            self.maps = maps or SessionMaps()
            if self.own_maps:
                self.fds += self.maps.fds
            self.state_fd = self._map(4, 8, 1, b"arx_kc_state", b.BPF_MAP_TYPE_ARRAY)
            self.seq_fd = self._map(4, 8, 1, b"arx_kc_seq", b.BPF_MAP_TYPE_ARRAY)
            self.victims_fd = self._map(16, 4, 64, b"arx_kc_victims")
            self.mounted_fd = self._map(8, 4, MAX_MOUNTED, b"arx_kc_mounted")
            self.log_fd = self._map(8, VALUE, MAX_LOG, b"arx_kc_log", 9)   # LRU: nunca se llena (se vacía al leer)
            self.userns_fd = self._map(8, VALUE, MAX_USERNS, b"arx_kc_userns", 9)
            self.sgids_fd = self._map(4, 8, SGIDS_MAX, b"arx_kc_sgids")
            self.lock_fd = self._map(4, _ks.LOCK_VALUE, 1, b"arx_kc_lock", b.BPF_MAP_TYPE_ARRAY)
            self.lock_put: tuple | None = None
            self.sgids: list[int] = []
            self.set_sensitive_gids(sensitive_gids())
            fds = {"state": self.state_fd, "seq": self.seq_fd, "victims": self.victims_fd,
                   "mounted": self.mounted_fd, "log": self.log_fd, "userns": self.userns_fd,
                   "sgids": self.sgids_fd, "lock": self.lock_fd, **self.maps.fds_dict()}
            want_shield = [h for h in SHIELD_HOOKS if hooks is None or h in hooks]
            if want_shield and self.task_btf:
                try:
                    self.shield = _ks.ShieldMaps()
                    self.fds += self.shield.fds
                    fds.update(self.shield.fds_dict())
                except b.BpfError as e:
                    self.shield = None
                    for h in want_shield:
                        self.why[h] = str(e)[:200]
            if self.shield is not None:
                try:
                    self.copies = sealedcopy.Answers(self.shield)
                    fds.update(self.copies.fds_dict())
                except (OSError, ValueError) as e:
                    self.why["copies"] = tr("the sealed copies of container runtimes cannot be compared: where the kernel "
                                            "does not hash files, they are refused ({e})", e=str(e)[:160])
            if lineage is not None:
                fds.update({k: v for k, v in lineage.fds_dict().items() if k in ("credexp", "shield_state", "homes", "units")})
            self._prepare_pins()
            self._load_commit_tracker(fds)   # antes que setuid: con él, setuid deja la identidad pendiente (#15)
            self.fds_all = fds
            for hook in sorted(HOOKS, key=lambda h: LAST.index(h) if h in LAST else -1):
                if hooks is not None and hook not in hooks:
                    continue
                if hook not in self.off["hooks"]:
                    if hook == "setgroups" and self._load_setgroups_fentry(fds):
                        continue
                    lack = (self.off.get("incomplete") or {}).get(hook)
                    if lack:   # existe y le falta algo: cuenta como lo que no cargó (estado, doctor, hallazgo)
                        self.why[hook] = tr("this kernel has the {h} hook but not what Arx reads from it ({what})",
                                            h=HOOKS[hook].removeprefix("bpf_lsm_"), what=lack)
                        continue
                    self.absent = {*getattr(self, "absent", set()), hook}   # el núcleo no lo trae (#7)
                    self.why[hook] = tr("this kernel has no {h} hook", h=HOOKS[hook].removeprefix("bpf_lsm_"))
                    continue
                if hook in SHIELD_HOOKS:
                    # 0.1.2 · lim-kernel: necesitan la tarea actual con BTF (5.11+) y sus mapas; las de credforge,
                    # además, el linaje (sus tracepoints llevan la identidad legítima de cada hilo)
                    why = (tr("loaded without the login session on this kernel") if not self.task_btf else
                           tr("its maps could not be created") if self.shield is None else
                           tr("needs the lineage tracepoints") if hook == "credexec" and lineage is None else None)
                    if why:
                        self.why[hook] = why
                        if hook == "credexec" and lineage is None and self.task_btf and self.shield is not None:
                            self.wants_lineage = {"credexec"}   # lo que decide, sin depender del texto traducido
                        continue
                    self._load_shield(hook, fds)
                    continue
                try:
                    try:
                        fd, _log = b.prog_load(program(hook, self.off, fds, self.task_btf), self.off["hooks"][hook],
                                               f"arx_kc_{hook}"[:15].encode())
                        self.modes[hook] = "full" if self.task_btf else "nolu"
                    except b.BpfError as first:
                        if not self.task_btf:
                            raise
                        fd, first_err = None, first
                        if hook in CREDENTIAL_HOOKS:
                            # tercera ronda (O7): si lo que falla es la exención de fcaps (mm->exe_file en este
                            # núcleo), se carga sin ella y con la sesión de inicio, y el estado dice la causa de verdad
                            try:
                                bare = {k: v for k, v in fds.items() if k != "fcaps"}
                                fd, _log = b.prog_load(program(hook, self.off, bare, True), self.off["hooks"][hook],
                                                       f"arx_kc_{hook}"[:15].encode(), variant=b"nofcaps")
                                self.modes[hook] = "full"
                                self.why[hook] = tr("loaded without the exemption for learned file capabilities "
                                                    "(this kernel's verifier refused it): {e}", e=str(first_err)[:160])
                                self.retried[hook] = self.why[hook]
                            except b.BpfError:
                                fd = None
                    if fd is None:
                        # sin bpf_get_current_task_btf (< 5.11): sin loginuid ni clase, solo apunta (bloque 10)
                        fd, _log = b.prog_load(program(hook, self.off, fds, False), self.off["hooks"][hook],
                                               f"arx_kc_{hook}"[:15].encode(), variant=b"nolu")
                        self.modes[hook] = "nolu"
                        self.why[hook] = tr("loaded without the login session (only records): {e}",
                                            e=str(first_err)[:160])
                        self.retried[hook] = self.why[hook]
                    self._link(hook, fd)
                    self.loaded[hook] = True
                except b.BpfError as e:
                    self.why[hook] = str(e)[:300]
            self._load_trackers(fds)
            self._arm_credforge()
            if not self.loaded:
                raise b.BpfError(0, tr("no kernel-cover program could load: {why}",
                                       why="; ".join(f"{k}: {v[:80]}" for k, v in list(self.why.items())) or "?"))
            for name in VICTIMS:
                b.map_update(self.victims_fd, name.encode()[:15].ljust(16, b"\0"), struct.pack("<I", 1))
            self.keep_answering()
        except BaseException:
            self.close()
            raise
        self.flags = None
        self.enforcing: set[str] = set()
        self.mounted: set[int] = set()
        self.last_seq = 0

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH) -> int:
        fd = b.map_create(k, v, n, name, kind)
        self.fds.append(fd)
        return fd

    SETGROUPS_FENTRY_NEEDS = ("task_cred", "cred_uid", "cred_euid", "cred_suid", "cred_fsuid", "cred_gid",
                              "cred_egid", "cred_sgid", "cred_fsgid", "cred_user_ns", "ns_level", "cred_group_info",
                              "gi_ngroups", "gi_gid")

    def _load_setgroups_fentry(self, fds: dict) -> bool:
        """0.1.2 · lim-kernel (Rocky 9): sin el gancho LSM task_fix_setgroups (Linux < 5.17), setgroups() a un grupo
        sensible no se veía en el núcleo (el conector de procesos tampoco: PROC_EVENT_GID solo sale si cambia un gid, no
        los suplementarios). Se carga el mismo juicio en un fentry de commit_creds (la cred nueva, ya en memoria del
        núcleo) y, en lugar de negar, el núcleo para el proceso antes de que ejecute nada con el grupo (DEC_KSTOP)."""
        tid = (self.off.get("func_ids") or {}).get("commit_creds")
        if not self.task_btf or tid is None or any(self.off.get(f) is None for f in self.SETGROUPS_FENTRY_NEEDS):
            return False
        try:
            fd, _log = b.prog_load(program("setgroups", self.off, {**fds, "_fentry": True}, True), tid,
                                   b"arx_kc_sgroups_f", 0, b.BPF_PROG_TYPE_TRACING, b.BPF_TRACE_FENTRY)
            self._link("setgroups", fd)
        except b.BpfError as e:
            self.why["setgroups"] = tr("this kernel has no {h} hook", h="task_fix_setgroups") + \
                f"; fentry commit_creds: {str(e)[:200]}"
            return False
        self.loaded["setgroups"] = True
        self.modes["setgroups"] = "full"
        self.fentry = {*getattr(self, "fentry", set()), "setgroups"}
        self.why["setgroups"] = tr("without the task_fix_setgroups hook on this kernel: watched at commit_creds, it "
                                   "stops the process before it uses the group instead of refusing it")
        return True

    def _link(self, name: str, prog_fd: int) -> int:
        """Engancha el programa y apunta el par (programa, enlace) y la huella del programa (prog_tag del núcleo) para
        verify() (revisión de L1, punto 5a)."""
        self.fds.append(prog_fd)
        link = b.attach(prog_fd)   # si falla, el programa queda en fds y se cierra con el resto
        self.fds.append(link)
        info = _fdinfo(prog_fd)
        self.links = [*getattr(self, "links", []), (name, prog_fd, link, info.get("prog_tag"), info.get("prog_id"))]
        return link

    def kept_links(self) -> dict[str, int]:
        """Los enlaces que deben seguir sin el gate (kept): todos, menos los que ya lleva el linaje fijado y los que solo
        paran a un proceso para que el gate lo mire o cuentan algo para él."""
        from arx.modules import kept
        skip = {"userns", *getattr(self, "fentry", set()), *(getattr(self, "pinned_trk", None) or ())}
        if "heir" not in kept.fds():
            skip |= set(_ks.PIN_GUARD)
        return {name: link for name, _prog, link, _tag, _pid in list(getattr(self, "links", [])) if name not in skip}

    def verify(self) -> dict:
        """Revisión de L1 (punto 5a): cada enlace esperado sigue vivo, con SU programa (el prog_id del enlace es el del
        programa que se cargó) y la huella del programa (prog_tag, un resumen de sus instrucciones) es la de la carga.
        {ok, total, bad: [nombre…]}. El programa se identifica por el descriptor que Arx tiene abierto, y mientras lo
        esté ni su id ni su huella cambian: comprobado una vez, se vuelve a leer cada PROGS_AGAIN_S; el del enlace, siempre."""
        bad = []
        now = time.monotonic()
        read = self.__dict__.setdefault("_progs_read", {})
        links = list(getattr(self, "links", []))
        alive = kernel_link_ids()   # verificación de 5e578fe: los enlaces que el núcleo dice que existen
        for name, prog_fd, link_fd, tag, pid_ in links:
            pi, at = read.get((prog_fd, pid_, tag), (None, 0.0))
            if pi is None or not 0 <= now - at < PROGS_AGAIN_S:
                pi = _fdinfo(prog_fd)
                read[(prog_fd, pid_, tag)] = pi, now
            li = _fdinfo(link_fd)
            if not pi or not li or pi.get("prog_tag") != tag or pi.get("prog_id") != pid_ or \
                    (li.get("prog_id") is not None and li.get("prog_id") != pid_) or \
                    (alive is not None and isinstance(li.get("link_id"), int) and li["link_id"] not in alive):
                bad.append(name)
                read.pop((prog_fd, pid_, tag), None)
        return {"ok": len(links) - len(bad), "total": len(links), "bad": bad}

    def missing(self) -> dict[str, str]:
        """Lo que este núcleo tiene pero no cargó, con su porqué (revisión de L1, #7). Lo que el núcleo no trae
        (userns_create antes de 6.1) no cuenta como degradado."""
        absent = getattr(self, "absent", set())
        return {h: why for h, why in list((self.why or {}).items()) if h not in self.loaded and h not in absent}

    def _load_shield(self, hook: str, fds: dict) -> None:
        """Un programa de kshield: dormible donde sirve (el núcleo tiene bpf_ima_file_hash, 5.18+) y, si no, o si no lo
        admite (un mapa LRU que un dormible no puede usar), sin dormir: ahí la copia sellada de un runtime la compara el
        gate (sealedcopy). `sleepable` dice cuál quedó."""
        if hook in ("bpfask", "bpfprog") and not bpfasks.ready(self.off, fds):
            self.why[hook] = tr("this kernel cannot keep a note per task (Linux 5.11 or later), so what each service loads into it is not told apart")
            return
        # quién preparó cada entrada lo apunta memexec: sin él, vale el nombre que le pone systemd
        names = b""
        if hook == "mmapx" and "given" in fds and "memexec" not in getattr(self, "powers_at", {}):
            fds, names = {k: v for k, v in fds.items() if k != "given"}, b"-names"
        hashes = hook in _ks.SLEEPABLE and self.off.get("file_hash") and hookmode.sleepable()
        ways = ([(True, _ks.BPF_F_SLEEPABLE)] if hashes else []) + [(False, 0)]

        def tries():
            yield from ((s, flags, fds, b"") for s, flags in ways)
            loop = {k: v for k, v in fds.items() if k != "steps"}        # sin bpf_for_each_map_elem (antes de 5.13)
            if hook in ("memexec", "mmapx", "memopen") and "steps" in fds:
                yield from ((s, flags, loop, b"loop") for s, flags in ways)
            # lo de unitpowers es, con mucho, lo más largo: si este núcleo no lo admite, lo demás de este gancho sí
            bare = {k: v for k, v in loop.items() if k not in unitpowers.MAPS}
            if hook not in ("mprot", "heapx", "bpfask", proctrace.HOOK, *unitpowers.ASK_HOOKS) and program(hook, self.off, bare) != program(hook, self.off, loop):
                yield from ((s, flags, bare, b"bare") for s, flags in ways)

        how = (b.BPF_PROG_TYPE_TRACING, b.BPF_MODIFY_RETURN) if hook in _ks.BY_RETURN else ()
        last = None
        first = None
        for sleepable, flags, maps, form in tries():
            try:
                fd, _log = b.prog_load(program(hook, self.off, {**maps, "_sleepable": sleepable}, True),
                                       self.off["hooks"][hook], f"arx_kc_{hook}"[:15].encode(), flags, *how,
                                       variant=form if form == b"bare" else form + names)
            except b.BpfError as e:
                last, first = e, first or e
                continue
            try:
                self._link(hook, fd)
            except b.BpfError as e:
                # enganchar también puede fallar (un núcleo sin trampolines BPF para este gancho: ENOTSUPP en arm64
                # antes de 6.4): se dice y no tumba al resto (Debian 12 arm64, medido)
                last = e
                continue
            self.loaded[hook] = True
            self.modes[hook] = "full"
            if form != b"bare":
                self.powers_at = {**getattr(self, "powers_at", {}), hook: time.monotonic()}
                if hook == "memexec" and "given" in maps:
                    self.shield.seed_given()
            else:
                self.why[hook] = self.retried[hook] = tr(
                    "loaded without what each service is learned doing (this kernel's verifier refused it): {e}",
                    e=str(first or last)[:160])
            if hook in _ks.SLEEPABLE:
                self.sleepable = {**getattr(self, "sleepable", {}), hook: sleepable}
            return
        self.why[hook] = str(last)[:300] if last else "?"

    def _load_trackers(self, fds: dict) -> None:
        """Los programas de kshield que solo llevan cuentas: el exec (credforge), el setuid si el de kguard no cargó, y
        las marcas de los sockets de agentes. Lo que no carga solo se dice."""
        sh, lin = self.shield, self.lineage
        tracks = []
        # revisión de L1 (#11): con el linaje clavado, los rastreadores se clavan también (siguen apuntando mientras
        # el gate se reinicia); el de setuid va suelto aunque el programa setuid de kguard ya lo haga, porque ese no se
        # clava (niega, y solo debe negar con el gate vivo)
        pin = self.pin
        if lin is not None and "credexec" in self.loaded:
            tracks.append(("trk_exec", "bpf_lsm_bprm_committing_creds", lambda: _ks.track_exec_program(self.off, fds)))
            if "setuid" not in self.loaded or pin:
                tracks.append(("trk_setuid", "bpf_lsm_task_fix_setuid",
                               lambda: _ks.track_setuid_program(self.off, fds)))
        if sh is not None and "agent" in self.loaded and self.off.get("sock_sk") is not None:
            tracks += [("agent_listen", "bpf_lsm_socket_listen", lambda: _ks.agent_mark_program(self.off, fds)),
                       ("agent_accept", "bpf_lsm_socket_accept", lambda: _ks.agent_mark_program(self.off, fds)),
                       ("agent_free", "bpf_lsm_sk_free_security", lambda: _ks.agent_free_program(fds))]
        if sh is not None and "exe_changes" in fds and all(self.off.get(k) is not None for k in _ks.CHANGED_FIELDS):
            ids, args = self.off.get("func_ids") or {}, self.off.get("dentry_arg") or {}
            tracks += [(name, func, lambda a=args.get(name): _ks.exe_changed_program(self.off, fds, a))
                       for name, func in _ks.EXE_CHANGES.items()
                       if name in args or ids.get(func) is None and name not in _ks.EXE_CHANGES_NEW]
        if sh is not None and "memopen" in getattr(self, "powers_at", {}) and unitpowers.links_ready(self.off, fds):
            self._load_links(fds)
        for name, func, build in tracks:
            tid = (self.off.get("func_ids") or {}).get(func)
            if tid is None:
                self.why[name] = tr("this kernel has no {h} hook", h=func.removeprefix("bpf_lsm_"))
                self.absent = {*getattr(self, "absent", set()), name}
                continue
            try:
                fd, _log = b.prog_load(build(), tid, f"arx_ks_{name}"[:15].encode())
                link = self._link(name, fd)
                self.loaded[name] = True
                if pin and name in _ks.TRACKER_LINKS and lin.store.pin(link, name):
                    self.pinned_trk.add(name)
            except b.BpfError as e:
                self.why[name] = str(e)[:300]
        if pin:
            self._load_pin_guard()

    def _load_links(self, fds: dict) -> None:
        """Los dos que apuntan a dónde lleva el enlace que un intérprete tiene por guion (unitpowers.link_program). El segundo
        solo hace falta donde el sistema de ficheros no tiene ese texto en el inodo."""
        ids, loop = self.off.get("func_ids") or {}, {k: v for k, v in fds.items() if k != "steps"}
        forms = [(fds, b""), *([(loop, b"loop")] if "steps" in fds else [])]
        arg = self.off.get("link_arg")
        for name, func, how, ways in (
                ("script_link", unitpowers.LINK_HOOK, (), [(lambda m=m: unitpowers.link_program(self.off, m), v) for m, v in forms]),
                ("link_text", unitpowers.LINK_TEXT, (b.BPF_PROG_TYPE_TRACING, b.BPF_TRACE_FENTRY),
                 [(lambda: unitpowers.link_text_program(self.off, fds, arg), b"")] if arg is not None else [])):
            if ids.get(func) is None or not ways:
                self.why[name] = tr("this kernel has no {h} hook", h=func.removeprefix("bpf_lsm_"))
                self.absent = {*getattr(self, "absent", set()), name}
                continue
            for build, variant in ways:
                try:
                    fd, _log = b.prog_load(build(), ids[func], f"arx_ks_{name}"[:15].encode(), 0, *how, variant=variant)
                    self._link(name, fd)
                except b.BpfError as e:
                    self.why.setdefault(name, str(e)[:300])
                    continue
                self.loaded[name] = True
                self.why.pop(name, None)
                break

    def _prepare_pins(self) -> None:
        lin = self.lineage
        self.pin = lin is not None and getattr(lin, "pinned", False)
        self.pinned_trk: set[str] = set()
        self.prev_trk = {n for n in _ks.TRACKER_LINKS if self.pin and lin.store.exists(n)}

    def _load_commit_tracker(self, fds: dict) -> None:
        """Revisión de L1 (#15): el fentry de commit_creds que confirma la identidad de un setuid cuando su cred se
        aplica de verdad. Sin él (sin trampolines BPF en este núcleo), el setuid la apunta en el gancho, como antes."""
        lin = self.lineage
        tid = (self.off.get("func_ids") or {}).get("commit_creds")
        if lin is None or "pending" not in lin.fds_dict() or tid is None:
            return
        try:
            fd, _log = b.prog_load(_ks.track_commit_program({"credexp": lin.credexp_fd, "pending": lin.pending_fd}),
                                   tid, b"arx_ks_trkcomm", 0, b.BPF_PROG_TYPE_TRACING, b.BPF_TRACE_FENTRY)
            link = self._link("trk_commit", fd)
        except b.BpfError as e:
            self.why["trk_commit"] = tr("without fentry on commit_creds: a setuid that the hook lets through and then "
                                        "fails is taken as applied ({e})", e=str(e)[:160])
            if self.pin:
                lin.store.drop("trk_commit")
            return
        self.loaded["trk_commit"] = True
        fds["pending"] = lin.pending_fd
        if self.pin and lin.store.pin(link, "trk_commit"):
            self.pinned_trk.add("trk_commit")

    def _trackers_needed(self) -> set[str]:
        return {"trk_exec", "trk_setuid", *(["trk_commit"] if "trk_commit" in self.loaded else [])}

    def _load_pin_guard(self) -> None:
        """Revisión de L1 (#11): lo clavado del linaje, protegido mientras el gate vive (kshield.pin_guard_program)."""
        lin, sh = self.lineage, self.shield
        key = lin.store.dir_key() if lin is not None and lin.store is not None else None
        need = ("i_ino", "i_sb", "s_dev", "map_id")
        if sh is None or key is None or any(self.off.get(f) is None for f in need):
            self.why["pin_guard"] = tr("the pinned lineage is not guarded on this kernel (it needs the shield maps "
                                       "and the inode and bpf_map hooks)")
            return
        if not sh.has_arx(os.getpid()):
            # la guarda niega a quien no sea Arx: hasta que el gate está comprobado como tal, no se pone (retry_pin_guard)
            self.pin_waits = True
            self.why["pin_guard"] = tr("waiting until the gate is verified as Arx's own process")
            return
        self.pin_waits = False
        self.why.pop("pin_guard", None)
        try:
            self.pindir_fd = self._map(16, 8, 4, b"arx_ks_pindir")
            self.pinids_fd = self._map(4, 8, 64, b"arx_ks_pinids")
            self.pindeny_fd = self._map(4, 8, 1024, b"arx_ks_pindeny", 9)
        except b.BpfError as e:
            self.why["pin_guard"] = str(e)[:200]
            return
        b.map_update(self.pindir_fd, key, struct.pack("<Q", 1))
        for fd in lin.map_fds():
            mid = _fdinfo(fd).get("map_id")
            if isinstance(mid, int) and mid:
                b.map_update(self.pinids_fd, struct.pack("<I", mid), struct.pack("<Q", 1))
        fds = {"pindir": self.pindir_fd, "pinids": self.pinids_fd, "pindeny": self.pindeny_fd,
               "arxid": sh.fds_dict()["arxid"]}
        self.pin_seen: dict[int, int] = {}
        for name, (func, dirs) in _ks.PIN_GUARD.items():
            tid = (self.off.get("func_ids") or {}).get(func)
            if tid is None:
                self.why[name] = tr("this kernel has no {h} hook", h=func.removeprefix("bpf_lsm_"))
                self.absent = {*getattr(self, "absent", set()), name}
                continue
            try:
                fd, _log = b.prog_load(_ks.pin_guard_program(self.off, fds, dirs), tid, f"arx_ks_{name}"[:15].encode())
                self._link(name, fd)
                self.loaded[name] = True
            except b.BpfError as e:
                self.why[name] = str(e)[:300]

    def retry_pin_guard(self) -> bool:
        """La guarda de lo clavado, si esperaba a que el gate estuviera comprobado y ya lo está. True si se puso ahora."""
        if not getattr(self, "pin_waits", False):
            return False
        self._load_pin_guard()
        return not self.pin_waits

    def set_valuable(self, trees, budget: int, window_s: int, accept=False, budgets: dict | None = None,
                     actor_budgets: dict | None = None, names: dict | None = None, roots: dict | None = None,
                     pool_caps: dict | None = None, live_budgets: dict | None = None, live_learning=(),
                     live_watch: bool = False) -> dict:
        """Revisión de L1 (punto 5c): el freno de árboles valiosos, cargado la primera vez que hay árboles; sin árboles se
        suelta. {árbol: id}."""
        try:
            return self._set_valuable(trees, budget, window_s, accept=accept, budgets=budgets,
                                      actor_budgets=actor_budgets, names=names, roots=roots, pool_caps=pool_caps,
                                      live_budgets=live_budgets, live_learning=live_learning, live_watch=live_watch)
        finally:
            # cargado y con sus listas, o sin árboles: puede sustituir a lo del gate anterior. Si no cargó, sigue aquello
            self.valuable_told = not trees or self.valuable is not None

    def _set_valuable(self, trees, budget: int, window_s: int, accept=False, budgets: dict | None = None,
                      actor_budgets: dict | None = None, names: dict | None = None, roots: dict | None = None,
                      pool_caps: dict | None = None, live_budgets: dict | None = None, live_learning=(),
                      live_watch: bool = False) -> dict:
        vb = getattr(self, "valuable", None)
        if not trees:
            if vb is not None:
                vb.close()
                self.valuable = None
            return {}
        if vb is None:
            if self.shield is None:
                self.why["valuable"] = tr("its maps could not be created")
                return {}
            try:
                vb = self.valuable = _ks.ValuableBrake(self.off, self.shield.fds_dict()["arxid"],
                                                       self.shield.fds_dict().get("exempt"))
            except b.BpfError as e:
                self.why["valuable"] = str(e)[:200]
                self.valuable = None
                return {}
            self.why.update(vb.why)
        return vb.set(trees, budget, window_s, accept=accept, budgets=budgets, actor_budgets=actor_budgets, names=names,
                      roots=roots, pool_caps=pool_caps, live_budgets=live_budgets, live_learning=live_learning,
                      live_watch=live_watch)

    def valuable_seed_live(self, **kw) -> dict:
        """ktrees-map: lo proyectado con escritura antes de que el freno lo viera, de /proc/*/maps (kshield.seed_live,
        por vueltas: `budget_s`, `max_pids`)."""
        vb = getattr(self, "valuable", None)
        return vb.seed_live(**kw) if vb is not None and hasattr(vb, "seed_live") else {}

    def valuable_live_sample(self) -> tuple | None:
        """La última pasada entera: (cuándo, {(árbol, cuenta estable): proyecciones a la vez}) (kshield.live_sample)."""
        vb = getattr(self, "valuable", None)
        return vb.live_sample() if vb is not None and hasattr(vb, "live_sample") else None

    def valuable_attempts(self) -> list[dict]:
        vb = getattr(self, "valuable", None)
        return vb.attempts() if vb is not None else []

    def valuable_windows_done(self) -> dict:
        vb = getattr(self, "valuable", None)
        return vb.windows_done() if vb is not None else {"actor": [], "total": [], "now": {}}

    def valuable_window_used(self, loginuid: int, ses: int) -> dict:
        vb = getattr(self, "valuable", None)
        return vb.window_used(loginuid, ses) if vb is not None else {}

    def valuable_set_self(self, tgid: int, start_ticks: int) -> None:
        vb = getattr(self, "valuable", None)
        if vb is not None and hasattr(vb, "set_self"):
            vb.set_self(tgid, start_ticks)

    def valuable_released(self) -> list:
        """[(árbol, clave en hex)] que soltó la última puesta (aceptado con la orden de una cuenta)."""
        vb = getattr(self, "valuable", None)
        return [(t, k.hex()) for t, k in (getattr(vb, "released", None) or [])]

    def valuable_tree_keys(self) -> dict:
        """{nombre del árbol: las claves de las carpetas que el freno protege por él ahora, en hex: (ino, s_dev) y su
        subvolumen de btrfs (0: no es btrfs), 24 bytes}."""
        vb = getattr(self, "valuable", None)
        return {t: sorted(k.hex() for k in keys) for t, keys in (getattr(vb, "roots", None) or {}).items()}

    def valuable_unresolved(self) -> list:
        """[(árbol, clave en hex)]: carpetas de antes, en btrfs y sin su subvolumen, que la última puesta no cargó."""
        vb = getattr(self, "valuable", None)
        return [(t, k.hex()) for t, k in (getattr(vb, "unresolved", None) or [])]

    def valuable_btrfs_blind(self) -> list:
        """Los árboles en btrfs cuyo subvolumen el freno no distingue (sin el BTF de btrfs)."""
        vb = getattr(self, "valuable", None)
        return list(getattr(vb, "btrfs_blind", None) or [])

    def valuable_set_cgdeep(self, levels: dict) -> None:
        vb = getattr(self, "valuable", None)
        if vb is not None and hasattr(vb, "set_cgdeep"):
            vb.set_cgdeep(levels)

    def valuable_stops(self) -> list[dict]:
        vb = getattr(self, "valuable", None)
        return vb.stops() if vb is not None else []

    def valuable_dir_attempts(self) -> list[dict]:
        vb = getattr(self, "valuable", None)
        return vb.dir_attempts() if vb is not None else []

    def set_valuable_windows(self, windows) -> None:
        """Las ventanas de Arx abiertas con una cuenta, para que su sesión pueda sacar un directorio de un árbol."""
        vb = getattr(self, "valuable", None)
        if vb is not None:
            vb.set_windows(windows)

    def pin_attempts(self) -> list[dict]:
        """Quién intentó tocar lo clavado del linaje (y el núcleo se lo negó): como los intentos de pedir por su id un
        objeto BPF de Arx (modguard), para el hallazgo self_tamper."""
        fd = getattr(self, "pindeny_fd", None)
        if fd is None:
            return []
        out = []
        for k, v in b.map_items(fd, 4, 8, limit=1024).items():
            tgid, n = struct.unpack("<I", k)[0], struct.unpack("<Q", v)[0]
            new = n - self.pin_seen.get(tgid, 0)
            if new > 0:
                self.pin_seen[tgid] = n
                out.append({"pid": tgid, "n": new, "kind": "arx_pin", "decision": "denied", "uid": None, "comm": None})
        return out

    def _arm_credforge(self) -> None:
        """Revisión de L1 (#1, #2): credforge solo se arma con todo lo que lleva la identidad legítima enganchado: el
        programa que la comprueba (credexec), el seguimiento del exec (trk_exec) y el de setuid (en el programa de
        setuid de kguard o el suelto). Si falta algo, no se arma y se dice qué."""
        lin = self.lineage
        if lin is None or "credexec" not in self.loaded:
            return
        missing = [n for n, ok in (("trk_exec", "trk_exec" in self.loaded),
                                   ("setuid", "setuid" in self.loaded or "trk_setuid" in self.loaded)) if not ok]
        if missing:
            self.why["credforge"] = tr("not armed: its trackers did not load ({missing})", missing=", ".join(missing))
            return
        # revisión de L1 (#11): sin hueco tras reiniciar el gate. Si los mapas del linaje y sus cinco rastreadores
        # siguieron clavados (enganchados) mientras no estaba, la identidad legítima de cada hilo es la de siempre:
        # credforge sigue armado desde la primera vez. Si falta algo, se borra lo apuntado y se arma de nuevo (TOFU)
        trk = self._trackers_needed()
        armed_at = lin.armed_ns() if hasattr(lin, "armed_ns") else 0
        if getattr(lin, "continuous", False) and armed_at and trk <= getattr(self, "prev_trk", set()) and \
                trk <= getattr(self, "pinned_trk", set()):
            lin.load_ns = armed_at
            self.armed = True
            self.continued = True
            return
        try:
            if armed_at or getattr(lin, "reused", False):   # también lo que dejó un gate que se fue con credforge en pausa
                lin.disarm()
            lin.arm()
            self.armed = True
        except (b.BpfError, OSError) as e:
            self.why["credforge"] = str(e)[:200]

    def set_shield_flags(self, strict_services: bool, devmem_services: bool) -> None:
        """Lo que kshield niega además a los servicios: con --enforce y la base madura, BPF que lee el núcleo y el swap
        a lo no aprendido; sin CONFIG_STRICT_DEVMEM, /dev/mem."""
        self._extra((_ks.F_STRICT_SVC if strict_services else 0) | (_ks.F_DEVMEM_SVC if devmem_services else 0),
                    _ks.F_STRICT_SVC | _ks.F_DEVMEM_SVC)

    def set_powers_on(self, on: bool) -> None:
        """Si lo que un servicio no había hecho nunca (unitpowers) se niega, o solo se apunta."""
        self._extra(_ks.F_POWERS if on and getattr(self, "enforcing", None) else 0, _ks.F_POWERS)

    def powers_refused(self) -> list[str]:
        """Los poderes por unidad que se niegan ahora mismo: su programa está cargado y la política lo pide."""
        if self.shield is None or not (self.flags or 0) & _ks.F_POWERS:
            return []
        return list(self.powers_since())

    def powers_since(self) -> dict[str, float]:
        """{poder: desde cuándo (reloj monotónico) está puesto lo que lo mira}. Uno puede estar en varios programas: cuentan
        los que cargaron con esa parte, y la hora es la del último que se puso."""
        at = {h: t for h, t in getattr(self, "powers_at", {}).items() if self.modes.get(h)} if self.shield is not None else {}
        return {n: max(at[h] for h in hooks if h in at) for n, hooks in unitpowers.HOOKS_OF.items()
                if (at.keys() >= set(hooks) if n == bpfasks.NAME else at.keys() & set(hooks))}

    def _extra(self, bits: int, mask: int) -> None:
        self.extra_flags = (self.extra_flags & ~mask) | bits
        if self.flags is not None:
            want = (self.flags & ~mask) | bits
            if want != self.flags:
                b.map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<Q", want))
                self.flags = want

    def set_lock(self, on: bool, until_ns: int, session, user_cg: int | None, hibernates: bool = False,
                 units: bool = False) -> None:
        """0.1.2: con la autoprotección puesta (`on`), leer la memoria del núcleo pide la ventana de módulos a cualquier
        sesión, e hibernar, a todos, salvo que este servidor pueda sin ella (`hibernates`: coreguard). `until_ns` (reloj
        monótono) y `session` (loginuid, sesión de auditoría): la ventana abierta y quién la abrió. `units`: lo que arranca
        systemd desde una unidad que Arx no conoce, también (knownunits). El plazo se da de nuevo en cada repaso: solo se
        escribe si cambia de verdad."""
        ok = bool(session) and None not in session and UNSET not in session and until_ns > 0
        who = int(session[0]) | int(session[1]) << 32 if ok else 0
        flags = (1 | (_ks.LOCK_HIBERNATES if hibernates else 0) | (_ks.LOCK_UNITS if units else 0)) if on else 0
        want = (flags, max(0, int(until_ns)), who, max(0, int(until_ns)) if ok else 0, int(user_cg or 0))
        was = self.lock_put
        if was is not None and (was[0], was[2], was[4], bool(was[1]), bool(was[3])) == \
                (want[0], want[2], want[4], bool(want[1]), bool(want[3])) and abs(was[1] - want[1]) < LOCK_SLACK_NS:
            return
        b.map_update(self.lock_fd, struct.pack("<I", 0), struct.pack("<QQQQQ", *want))
        self.lock_put = want

    def set_sensitive_gids(self, gids) -> None:
        """gid sensible → su bit (1 << posición). Se rehace entero si cambia (un grupo docker que aparece)."""
        want = list(gids)[:SGIDS_MAX]
        if want == self.sgids:
            return
        for g in self.sgids:
            b.map_delete(self.sgids_fd, struct.pack("<I", g))
        for i, g in enumerate(want):
            b.map_update(self.sgids_fd, struct.pack("<I", g), struct.pack("<Q", 1 << i))
        self.sgids = want

    def keep_answering(self) -> None:
        """El hilo que compara las copias selladas de los runtimes, en marcha (y otra vez si terminó)."""
        copies = getattr(self, "copies", None)
        if copies is not None and "memexec" in self.loaded:
            copies.start()

    def own_fds(self) -> list[int]:
        vb = getattr(self, "valuable", None)   # revisión de L1 (punto 5c): el freno de árboles valiosos, protegido igual
        copies = getattr(self, "copies", None)
        return [*self.fds, *(copies.fds if copies is not None else ()), *(() if self.own_maps else self.maps.fds),
                *(vb.fds if vb is not None else ())]

    def set_policy(self, enforce_hooks) -> None:
        """Qué ganchos niegan («enforce»); el resto solo apunta. Quién administra va en los mapas de sesión."""
        flags = 0
        enforcing = set()
        for hook in enforce_hooks or ():
            if self.modes.get(hook) == "full" and F_ENFORCE.get(hook):   # sin loginuid no se niega (bloque 10)
                flags |= F_ENFORCE[hook]
                enforcing.add(hook)
        flags &= ~_ks.F_POWERS       # ese lo pone set_powers_on: depende de lo aprendido, no del modo
        self.enforcing = enforcing   # lo que de verdad niega ahora, para el estado (S20)
        flags |= getattr(self, "extra_flags", 0) if enforcing & set(SHIELD_HOOKS) else 0
        if flags != self.flags:
            b.map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<Q", flags))
            self.flags = flags

    def set_mounted(self, devs) -> None:
        want = {int(d) for d in list(devs)[:MAX_MOUNTED]}
        for d in self.mounted - want:
            b.map_delete(self.mounted_fd, struct.pack("<Q", d))
        for d in want - self.mounted:
            b.map_update(self.mounted_fd, struct.pack("<Q", d), struct.pack("<I", 1))
        self.mounted = want

    def seq(self) -> int:
        try:
            count = self.__dict__.get("_seq")
            if count is None or count.fd != self.seq_fd:
                count = self._seq = b.Counter(self.seq_fd)
            return count.read()
        except (b.BpfError, OSError):
            return self.last_seq

    def drain(self) -> list[dict]:
        """Lo apuntado desde la última vez (y fuera del mapa: uno lleno perdería lo siguiente)."""
        out = []
        for fd, limit in ((self.log_fd, MAX_LOG), (self.userns_fd, MAX_USERNS)):
            for k, v in b.map_items(fd, 8, VALUE, limit=limit).items():
                b.map_delete(fd, k)
                ev = decode(k, v)
                if fd == self.userns_fd:
                    ev["pid"] = ev["b"]   # la clave es la cuenta; el último proceso va en b; n, cuántos
                ev["mode"] = self.modes.get(SUB_HOOK.get(ev["hook"], ev["hook"]), "full")
                try:
                    self._describe(ev)
                except Exception as err:  # noqa: BLE001 - ya no está en el mapa: se dice como vino, y los demás también
                    vitals.swallowed("kguard.KernelCover.drain", err)
                out.append(ev)
        return out

    def _describe(self, ev: dict) -> None:
        """Lo que del registro solo se sabe mirando el servidor: la unidad, el programa, la razón por su nombre."""
        if ev["hook"] == "suidmap" and self.shield is not None:   # revisión de L1 (#9): para aceptar el par
            lk = self.shield.lib_key(ev["pid"])
            if lk:
                ev["lib_key"] = lk
        if ev["hook"] == "anonscript" and self.shield is not None:
            ev["unit"] = self.shield.unit_name(ev["cg2"])
        if ev["hook"] in rareasks.VALUED and self.shield is not None:
            rareasks.describe(ev, self.shield)
        elif ev["hook"] == bpfasks.NAME and self.shield is not None:
            bpfasks.describe(ev, self.shield)
        elif ev["hook"] in unitpowers.POWERS and self.shield is not None:
            ev["unit"] = self.shield.unit_name(ev["cg2"])
            ev["exe_known"] = self.shield.exe_of(ev["b"], ev["unit"] or "")
        if ev["hook"] == "memdev":   # la razón de lockdown por su nombre (el número cambia con el núcleo)
            names = {v: k for k, v in (self.off.get("lockdown") or {}).items()}
            ev["reason"] = names.get(ev["a"], str(ev["a"]))
            if ev["denied"] and self.lock_put is not None and self.lock_put[0]:
                ev["locked"] = True          # con la autoprotección puesta: lo que pide la ventana

    def close(self) -> None:
        if getattr(self, "valuable", None) is not None:
            self.valuable.close()
            self.valuable = None
        if getattr(self, "armed", False) and self.lineage is not None:
            if not (getattr(self.lineage, "pinned", False) and
                    self._trackers_needed() <= getattr(self, "pinned_trk", set())):
                # sin sus rastreadores, credforge no puede seguir juzgando (revisión de L1, #1); con ellos clavados
                # (#11), siguen apuntando y el gate siguiente lo retoma sin hueco
                self.lineage.disarm()
            self.armed = False
        if getattr(self, "shield", None) is not None and hasattr(self.shield, "release"):
            self.shield.release()   # otro hilo del gate puede estar poniendo al día su mapa de identidad
        mine = set(self.fds)
        b.close_fds(self.fds, links=[x[2] for x in getattr(self, "links", []) if x[2] in mine])
        self.fds = []
        if getattr(self, "copies", None) is not None:
            self.copies.close()


# ── lo que el gate le pone al núcleo ─────────────────────────────────────────
def kernel_dev(major: int, minor: int) -> int:
    return (int(major) << 20) | int(minor)


def mounted_devs(mountinfo: str | None = None, sys_root: str = "/sys", swaps: str | None = None,
                 dev_root: str = "", zfs_devices: list[str] | None = None, held=(), held_zfs: bool = False) -> set[int]:
    """Los dispositivos en uso, como dev | tipo << 32 (1 bloques, 2 caracteres): lo montado (también btrfs y ZFS, cuyo
    montaje dice 0:N: el disco sale de su fuente o de su pool), su disco entero si es una partición, lo que hay debajo
    (LVM, RAID, cifrado: slaves) y lo que hay ENCIMA (un dm o un loop sobre la partición montada: holders, S14), el swap,
    y el paso directo de esos discos (/dev/sg*, /dev/ng*, el controlador NVMe). Escribir en cualquiera destruye lo
    montado. `zfs_devices`: los discos de los pools de ZFS ya sabidos (en el gate, los que le pasa el guardián: el gate
    no ejecuta `zpool`); sin ellos, `zpool status` aquí mismo. `held` (dispositivos) y `held_zfs`: las versiones de recuperación
    que Arx tiene abiertas. Lo que hay debajo de ellas está en uso aunque su volumen esté sin montar; el volumen mismo no."""
    if mountinfo is None:
        mountinfo = _read("/proc/1/mountinfo", 1 << 20) or _read("/proc/self/mountinfo", 1 << 20)
    todo: list[tuple[int, int]] = []
    zfs = held_zfs
    for line in textlines(mountinfo):
        pre, sep, post = line.partition(" - ")
        f, tail = pre.split(), post.split()
        if len(f) > 3 and ":" in f[2]:
            try:
                ma, mi = (int(x) for x in f[2].split(":", 1))
            except ValueError:
                continue
            if ma:
                todo.append((ma, mi))
            elif len(tail) > 1:
                if tail[0] == "zfs":
                    zfs = True
                elif tail[1].startswith("/dev/"):     # btrfs y otros con dispositivo anónimo: su fuente
                    rd = _rdev(dev_root + tail[1])
                    if rd:
                        todo.append(rd)
    if swaps is None:
        swaps = _read("/proc/swaps", 65536)
    for line in textlines(swaps)[1:]:
        dev = line.split()[0] if line.split() else ""
        if dev.startswith("/dev/"):
            rd = _rdev(dev_root + dev)
            if rd:
                todo.append(rd)
    zfs_list = (list(zfs_devices) if zfs_devices is not None else _zfs_devices()) if zfs else []
    for path in (_btrfs_devices(sys_root) + zfs_list):
        rd = _rdev(dev_root + path)
        if rd:
            todo.append(rd)
    out: set[int] = set()
    seen: set[tuple[int, int]] = set()
    disks: set[str] = set()
    below = [(os.major(d), os.minor(d)) for d in held]
    way = ("slaves", "holders")
    while (todo or below) and len(out) < MAX_MOUNTED:
        if not todo:                              # lo montado, ya: queda lo de las versiones, solo hacia abajo
            todo, below, way = below, [], ("slaves",)
        ma, mi = todo.pop()
        if (ma, mi) in seen:
            continue
        seen.add((ma, mi))
        out.add(kernel_dev(ma, mi) | (DEV_BLK << 32))
        base = f"{sys_root}/dev/block/{ma}:{mi}"
        if os.path.exists(f"{base}/partition"):
            parent = _read(f"{base}/../dev").strip()
            if ":" in parent:
                todo.append(tuple(int(x) for x in parent.split(":", 1)))
        else:
            name = os.path.basename(os.path.realpath(base))
            if name:
                disks.add(name)
        for rel in way:
            try:
                for d in os.listdir(f"{base}/{rel}"):
                    dev = _read(f"{base}/{rel}/{d}/dev").strip()
                    if ":" in dev:
                        todo.append(tuple(int(x) for x in dev.split(":", 1)))
            except OSError:
                pass
    # un loop cuyo respaldo es un dispositivo de los de arriba
    try:
        for name in os.listdir(f"{sys_root}/block"):
            if name.startswith("loop"):
                backing = _read(f"{sys_root}/block/{name}/loop/backing_file").strip()
                if backing.startswith("/dev/"):
                    rd = _rdev(dev_root + backing)
                    if rd and kernel_dev(*rd) | (DEV_BLK << 32) in out:
                        dev = _read(f"{sys_root}/block/{name}/dev").strip()
                        if ":" in dev:
                            out.add(kernel_dev(*(int(x) for x in dev.split(":", 1))) | (DEV_BLK << 32))
    except OSError:
        pass
    # el paso directo de esos discos: SCSI genérico y NVMe genérico y su controlador
    for disk in disks:
        for rel in (f"block/{disk}/device/scsi_generic", f"block/{disk}/device/generic"):
            try:
                for g in os.listdir(f"{sys_root}/{rel}") if os.path.isdir(f"{sys_root}/{rel}") else []:
                    dev = _read(f"{sys_root}/{rel}/{g}/dev").strip()
                    if ":" in dev:
                        out.add(kernel_dev(*(int(x) for x in dev.split(":", 1))) | (DEV_CHR << 32))
            except OSError:
                pass
        m = re.fullmatch(r"nvme(\d+)n(\d+)", disk)
        if m:
            for cls, name in (("nvme-generic", f"ng{m.group(1)}n{m.group(2)}"), ("nvme", f"nvme{m.group(1)}")):
                dev = _read(f"{sys_root}/class/{cls}/{name}/dev").strip()
                if ":" in dev:
                    out.add(kernel_dev(*(int(x) for x in dev.split(":", 1))) | (DEV_CHR << 32))
    return out


def _rdev(path: str) -> tuple[int, int] | None:
    try:
        rd = os.stat(path).st_rdev
    except OSError:
        return None
    return (os.major(rd), os.minor(rd)) if rd else None


def _btrfs_devices(sys_root: str) -> list[str]:
    """Todos los discos de cada btrfs montado (uno multidispositivo solo enseña uno en mountinfo)."""
    return [d for group in _btrfs_groups(sys_root) for d in group]


def _btrfs_groups(sys_root: str) -> list[list[str]]:
    """Los discos de cada btrfs montado, cada uno por su lado."""
    out = []
    base = f"{sys_root}/fs/btrfs"
    try:
        for fsid in os.listdir(base):
            try:
                out.append([f"/dev/{d}" for d in os.listdir(f"{base}/{fsid}/devices")])
            except OSError:
                continue
    except OSError:
        pass
    return out


_zfs_cache = memo.Memo(ttl=300.0, retry=5.0, retry_max=120.0, size=1, stale=True)   # los discos de ZFS


def zfs_mounted(mountinfo: str | None = None) -> bool:
    if mountinfo is None:
        mountinfo = _read("/proc/1/mountinfo", 1 << 20) or _read("/proc/self/mountinfo", 1 << 20)
    return any(line.partition(" - ")[2].split()[:1] == ["zfs"] for line in textlines(mountinfo))


def _zfs_devices() -> list[str]:
    """Los discos de los pools de ZFS (`zpool status -P`), como mucho cada 5 minutos. Solo en el guardián (y la línea
    de órdenes): el gate los recibe de él (gatefix3)."""
    import subprocess
    def ask():
        if not runcmd.tool("zpool"):
            return ()
        try:
            r = runcmd.run(["zpool", "status", "-P", "-L"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return memo.UNKNOWN      # sin respuesta: lo de antes sigue valiendo y se vuelve a preguntar al poco
        return tuple(re.findall(r"^\s+(/dev/\S+)", r.stdout, re.M))
    return list(_zfs_cache.get(None, ask, ()) or ())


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


TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:")


def temp_exe(exe: str | None) -> bool:
    """¿Corre desde un sitio donde escribe cualquiera, desde memoria o ya borrado? (lo que nunca instaló un paquete)"""
    return bool(exe) and (exe.startswith(TEMP_PREFIXES) or exe.endswith(" (deleted)"))


def should_stop(ev: dict) -> bool:
    """¿Lo para el gate al momento? Revisión 0.1.2 (bloques 3, 10 y 11): lo que el núcleo NEGÓ a quien se comprobó que no
    administra o a un servicio (lo intentó: no hay a quién perjudicar parándolo) y lo de un servicio que corre desde un
    sitio temporal o desde memoria. Nunca una sesión de administración ni una desconocida, ni lo apuntado sin loginuid
    (variante sin sesión: todo parece un servicio), ni systemd, ni un ptrace concedido (parar a quien se enganchó puede
    dejar parada a la víctima: eso lo decide response, que lo termina si hace falta)."""
    hook, cls = ev.get("hook"), ev.get("class")
    if ev.get("pid") in (0, 1, os.getpid()) or hook == "userns" or cls in ("admin", "unknown", "unit"):
        return False   # «unit»: un servicio que Arx no conoce aún puede ser de quien administra: basta con la negativa
    if ev.get("package_tx") or ev.get("fcap"):
        return False   # lo de una transacción de paquetes nunca se para (un grub-install a medias: O6); ni una fcap
        # aprendida (bloque 7, O7)
    if ev.get("mode") == "nolu" and hook in ("ptrace", "blk", "blkpg", "agent"):
        return False
    if hook in unitpowers.POWERS:
        return False   # lo poco común de un servicio: basta con la negativa, el servicio sigue
    if ev.get("self_clone"):
        return False   # revisión de L1 (#3): un runtime que se reejecuta desde su copia sellada (se aprende)
    if ev.get("reason") == "LOCKDOWN_HIBERNATION":
        return False   # 0.1.2: lo pregunta systemd-logind (CanHibernate) y lo pide systemd-sleep, por encargo de quien
        # lo ordenó: basta con la negativa, y un logind parado deja las sesiones nuevas esperando
    if ev.get("denied") and hook == "credforge" and _ks.protected_daemon(ev.get("pid")):
        # 0.1.2 · lim-kernel: el núcleo ya negó; a sshd, journald o systemd no se les para nunca (un falso positivo
        # en la cuenta de credenciales no puede dejar a nadie sin entrar al servidor)
        return False
    if ev.get("denied") or ev.get("kstopped"):
        return True
    if cls == "service" and hook in ("blk", "blkpg", "agent") and (temp_exe(ev.get("exe")) or
                                                                  _packaged(ev.get("exe"), ev.get("pid")) is False):
        return True   # bloque 11: un servicio, solo si su programa no es de ningún paquete o corre desde un sitio temporal
    return False


def _clk_tck() -> int:
    try:
        return os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, AttributeError):
        return 100


def same_birth(pid: int, birth_ns: int, start_ticks: int | None) -> bool:
    """¿El proceso de ese pid es el que apuntó el núcleo? group_leader->start_boottime (ns) frente al campo 22 de
    /proc/<pid>/stat (ticks): el comm del hilo se cambia con prctl (S11), el nacimiento no."""
    if not birth_ns or start_ticks is None:
        return False
    return birth_ns * _clk_tck() // 1_000_000_000 == start_ticks


def act(ev: dict, *_ignored) -> dict:
    """Completa lo apuntado con lo que se lee ahora (programa, nacimiento) y lo para si toca, por pidfd y con su
    nacimiento comprobado contra el que apuntó el núcleo."""
    from arx.modules import procsig
    pid = ev["pid"]
    start = _birth(pid)
    ev = {**ev, "exe": _exe(pid), "start": start, "admin": ev.get("class") == "admin"}
    if ev.get("hook") in ("blk", "blkpg", *unitpowers.POWERS):
        ev["package_tx"] = package_transaction(pid)
    if ev.get("hook") == "memexec" and ev.get("denied"):
        # revisión de L1 (#3): ¿era la copia sellada de sí mismo de un runtime que Arx no conocía? No se para y se aprende
        bb = ev.get("b") if isinstance(ev.get("b"), int) else 0
        parent = (bb & 0xFFFFFFFF) if (bb & 0xFFFFFFFF) > 1 else None
        ino, dev = (ev.get("a") or None), (bb >> 32) or None   # el memfd del registro (verificación de 5e578fe)
        got = _ks.self_clone_of(pid, ino=ino, dev=dev) or (_ks.self_clone_of(parent, ino=ino, dev=dev) if parent else None)
        if got:
            ev["self_clone"], ev["self_clone_exe"] = got[0].hex(), got[1]
    if ev.get("birth_ns"):
        if not same_birth(pid, ev["birth_ns"], start):
            ev["exe"], ev["start"] = None, None   # ya es otro proceso: no se le toca
    elif ev["exe"] and _comm(pid)[:15] != (ev.get("comm") or "")[:15]:
        ev["exe"], ev["start"] = None, None       # sin nacimiento apuntado (núcleo < 5.11): por su nombre
    if ev.get("hook") in unitpowers.POWERS and ev["exe"]:
        ev["exe"] = unitpowers.real_exe(pid, ev["exe"])
    if ev.get("hook") in unitpowers.POWERS and not ev["exe"]:
        from arx.modules import selfprotect
        ev["exe"] = ev.get("exe_known")           # ya acabó: el programa se sabe por su inodo
        ev["package_tx"] = ev["package_tx"] or selfprotect.package_db_busy()
    if ev.get("hook") == "scriptw" and unitpowers.runs_for_others(ev.get("unit") or "") and unitpowers.others_script(ev):
        ev["script"], ev["fgid"] = unitpowers.script_path(ev)
    if ev["start"] is not None and should_stop(ev) and not _arx(pid):
        ev["stopped"] = procsig.send(pid, signal.SIGSTOP, birth=ev["start"])
    return ev


def _arx(pid: int) -> bool:
    """¿Es de Arx, o puede serlo (una unidad en duda)? Solo para no pararlo: quien esté en duda se avisa igual."""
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


def _packaged(exe: str | None, pid: int | None = None) -> bool | None:
    if not exe or temp_exe(exe):
        return False
    try:
        from arx.modules import exeid
        return bool(exeid.package(pid, exe))
    except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: no se sabe
        return None


def _sev(e: dict, hook: str) -> str:
    """La gravedad por quién (revisión 0.1.2, bloque 3, O5; tercera ronda): lo de una transacción de paquetes es bajo
    sea quien sea; lo de una sesión de administración (también la que se hizo root con un su/sudo autenticado, aunque
    el registro del núcleo llegara antes que el mapa) es informativo y no entra en ninguna historia de intrusión; lo de
    una desconocida, medio; lo de quien no administra, crítico en los ganchos que niegan (credenciales, o lo que el
    núcleo negó con kernel.strict) y alto en los que solo apuntan; lo de un servicio, crítico en credenciales y, en
    memoria, agente y disco, solo si su programa no es de un paquete o corre desde un sitio temporal."""
    cls = e.get("class") or ("admin" if e.get("admin") else "unknown")
    if cls in ("nonadmin", "unknown") or e.get("mode") == "nolu":
        try:
            from arx.modules import privwatch
            pid = e.get("pid")
            seen = privwatch.session_class(pid) if e.get("mode") == "nolu" else None
            if seen == "admin" or (isinstance(pid, int) and privwatch.admin_session(pid)):
                cls = "admin"
            elif seen:
                cls = seen
        except Exception:  # noqa: BLE001
            pass
    if e.get("package_tx"):
        return "low"
    if cls == "admin":
        return "info"
    if cls == "unknown":
        return "med"
    if cls == "nonadmin":
        return "crit" if hook in CREDENTIAL_HOOKS or e.get("denied") else "high"
    if hook in CREDENTIAL_HOOKS:
        return "crit"
    from arx.modules import exeid
    if hook in ("blk", "blkpg") and _disk_tool(e.get("exe")) and not exeid.another(e.get("pid"), e.get("exe")):
        return "low"
    return "crit" if _packaged(e.get("exe"), e.get("pid")) is False else "high"


def _disk_tool(exe: str | None) -> bool:
    if not exe or not exe.startswith(("/usr/", "/sbin/", "/bin/", "/lib/")):
        return False
    base = os.path.basename(exe)
    return base in DISK_TOOLS or base.startswith(DISK_TOOL_PREFIXES)


MANAGERS = ("dpkg", "apt", "apt-get", "aptitude", "unattended-upgr", "unattended-upgrade", "packagekitd", "rpm",
            "dnf", "dnf5", "dnf-3", "yum", "microdnf", "zypper", "dnf-automatic")
# Tercera ronda (S-N3): la transacción se reconoce por el FICHERO del gestor de paquetes (su inodo), no por el nombre de
# un antepasado: `cp /bin/sh /tmp/x/dpkg; /tmp/x/dpkg -c 'dd of=/dev/sda'` ya no exime
MANAGER_PATHS = ("/usr/bin/dpkg", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/aptitude", "/usr/bin/unattended-upgrade",
                 "/usr/libexec/packagekitd", "/usr/lib/packagekit/packagekitd", "/usr/bin/rpm", "/usr/bin/dnf",
                 "/usr/bin/dnf5", "/usr/bin/dnf-3", "/usr/bin/yum", "/usr/bin/microdnf", "/usr/bin/zypper",
                 "/usr/bin/dnf-automatic")
_PY_FLAGS = frozenset({"-s", "-E", "-Es", "-sE", "-I", "-u", "-O", "-OO", "-B", "-W", "-Wignore"})


def _file_ids(paths) -> set[tuple[int, int]]:
    out = set()
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        out.add((st.st_dev, st.st_ino))
    return out


def package_transaction(pid: int, proc: str = "/proc", depth: int = 16, paths=MANAGER_PATHS) -> bool:
    """¿Desciende de una transacción de paquetes (dpkg/rpm, unattended-upgrades, PackageKit)? Por el fichero que corre
    cada antepasado (mismo dispositivo e inodo que el gestor de paquetes del sistema) y, en los que son Python o Perl
    (dnf, unattended-upgrades), por su script, que tiene que ser el del sistema y estar donde va el script (no detrás
    de un -c). Lo de un paquete no se para nunca (grub-install a mitad de escribir el arranque dejaría el servidor sin
    arrancar: O6/S10). Lo que corre y la ruta de su script los elige cada proceso: se miran sin esperar a nadie
    (fusefence.is_one_of)."""
    from arx.modules import fusefence
    ids = _file_ids(paths)
    if not ids:
        return False
    p = pid
    for _ in range(depth):
        raw = _read(f"{proc}/{p}/stat")
        try:
            ppid = int(raw.rsplit(")", 1)[1].split()[1])
        except (IndexError, ValueError):
            return False
        if fusefence.is_one_of(f"{proc}/{p}/exe", ids):
            return True
        try:
            exe = os.path.basename(os.readlink(f"{proc}/{p}/exe").removesuffix(" (deleted)"))
        except OSError:
            exe = ""
        if exe.startswith(("python", "perl")):
            argv = _read(f"{proc}/{p}/cmdline", 1024).split("\0")
            script = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else \
                (argv[2] if len(argv) > 2 and argv[1] in _PY_FLAGS else None)
            if script and script.startswith("/") and fusefence.is_one_of(script, ids):
                return True
        if ppid <= 1:
            return False
        p = ppid
    return False


def _this_process(e: dict) -> bool:
    """¿El proceso del registro es este mismo? Por su pid y su comienzo, los dos del núcleo."""
    from arx.modules import selfprotect
    if e.get("pid") != os.getpid() or not isinstance(e.get("start"), int):
        return False
    st = selfprotect._stat(os.getpid())
    return bool(st) and int(st[1]) == e["start"]


def findings(events: list[dict]) -> list[dict]:
    """De los eventos del gate (acción «kcover») a hallazgos. Lo de userns no avisa: se cruza en privwatch."""
    out = []
    for e in events:
        got = _findings([e])
        for f in got if e.get("unproven") else ():
            if e.get("denied") and f["sev"] == "med":
                f["sev"] = "high"
            f["why"] += " " + tr("This is because the directory of accounts (LDAP or sssd) could not be asked whether "
                                 "this account administers the server: until it answers, it is refused only what no "
                                 "ordinary account does. It corrects itself as soon as the directory answers again; if "
                                 "you cannot wait and the account administers, put it in the local sudo or wheel group")
        out += got
    return out


def _findings(events: list[dict]) -> list[dict]:
    from arx.modules import privwatch, selfprotect
    out = []
    for e in events:
        if e.get("action") != "kcover" or e.get("own"):
            continue   # H14 (campo rc3): lo del propio gate (su canario de credforge) no es un hallazgo
        if e.get("hook") == "ptrace" and _this_process(e):
            continue   # lo que mira de los demás quien cuenta esto, apuntado antes de que el gate lo diera de alta
        if e.get("hook") == "ptrace" and proctrace.denied_too(e, events):
            continue   # el mismo intento, que ya cuenta lo que ese servicio no había hecho nunca
        hook, who = e.get("hook"), _who(e)
        lu = e.get("loginuid")
        cls = e.get("class") or ("admin" if e.get("admin") else "unknown")
        user = selfprotect._user(lu) if lu is not None else selfprotect._user(e.get("uid"))
        target = {"pid": e.get("pid"), "start": e.get("start"), "exe": e.get("exe"), "comm": e.get("comm"),
                  **({"births": {str(e.get("pid")): e["start"]}} if isinstance(e.get("start"), int) else {}),
                  "uid": e.get("uid"), "loginuid": lu, "user": user, "stopped": bool(e.get("stopped")),
                  "denied": bool(e.get("denied")), "via": "kernel", "n": e.get("n"), "session": cls,
                  "admin": cls == "admin", **({"mode": e["mode"]} if e.get("mode") else {})}
        verdict = tr("the kernel refused it") if e.get("denied") else \
            tr("the kernel stopped it before it ran anything with it") if e.get("kstopped") else \
            tr("the kernel let it through (recorded)")
        if hook == "userns":
            privwatch.note_userns(e.get("pid"), e.get("uid"), lu, e.get("at"))
            from arx.modules import kcover
            kcover.note_userns_use(e.get("uid"))
            continue
        if e.get("fcap"):
            continue   # bloque 7 (O7): un programa con la capacidad de fichero aprendida; lo cruza privwatch
        if hook in _ks.KIND:   # 0.1.2 · lim-kernel: memoria anónima, set-uid inyectado, credenciales, lockdown, swap
            out += _ks.findings_for(e, target, who, user, verdict, cls)
            continue
        sev = _sev(e, hook)
        if hook == "setuid":
            out.append({"kind": "uid_elevation", "sev": sev,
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
            if hook == "setgroups":   # b = la máscara de los grupos sensibles ganados (bit = posición en sensitive_gids)
                sg = sensitive_gids()
                if int(gid or 0) & 0xFFFFFFFFFFFFFFFF == 0xFFFFFFFFFFFFFFFF:
                    target["too_many_groups"] = True   # más de 32: el núcleo no los mira uno a uno (N1)
                else:
                    target["groups"] = [g for i, g in enumerate(sg) if int(gid or 0) >> i & 1]
            out.append({"kind": "gid_elevation", "sev": sev,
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
            out.append({"kind": "memory_access", "sev": sev,
                        "detail": tr("{who} opened the memory of {victim} (pid {vpid}) to read or change it "
                                     "(ptrace, /proc/<pid>/mem or process_vm_readv): {verdict}", who=who,
                                     victim=victim, vpid=e.get("a"), verdict=verdict),
                        "why": tr("sshd, sudo and the key agents hold passwords and private keys in memory: reading "
                                  "them is how credentials are stolen without touching a file"),
                        "target": {**target, "victim_pid": e.get("a"), "victim_comm": victim},
                        "fp_key": f"memory_access|{e.get('exe')}|{victim}|{user}"})
        elif hook in ("blk", "blkpg"):
            raw = int(e.get("a") or 0)
            dev, chr_ = raw & 0xFFFFFFFF, (raw >> 32) == DEV_CHR
            out.append({"kind": "disk_wipe", "sev": sev,
                        "detail": (tr("{who} changed the partitions of a mounted disk ({major}:{minor}) with BLKPG: "
                                      "{verdict}", who=who, major=dev >> 20, minor=dev & 0xFFFFF, verdict=verdict)
                                   if hook == "blkpg" else
                                   tr("{who} opened the pass-through device ({major}:{minor}) of a mounted disk for "
                                      "writing: {verdict}", who=who, major=dev >> 20, minor=dev & 0xFFFFF,
                                      verdict=verdict) if chr_ else
                                   tr("{who} opened a mounted disk ({major}:{minor}) for writing: {verdict}", who=who,
                                      major=dev >> 20, minor=dev & 0xFFFFF, verdict=verdict)),
                        "why": tr("writing straight to a disk that is mounted (dd, shred, cat > /dev/sda) destroys the "
                                  "filesystem under the running system: it is what wipers do"),
                        "target": {**target, "device": f"{dev >> 20}:{dev & 0xFFFFF}",
                                   **({"package_tx": True} if e.get("package_tx") else {})},
                        "fp_key": f"disk_wipe|{e.get('exe')}|{dev}|{user}"})
        elif hook == "agent":
            owner = selfprotect._user(e.get("a")) or e.get("a")
            out.append({"kind": "agent_hijack", "sev": sev,
                        "detail": tr("{who} connected to the SSH agent of {owner}: {verdict}", who=who, owner=owner,
                                     verdict=verdict),
                        "why": tr("an agent's socket signs with its owner's keys: whoever reaches it logs into "
                                  "every server that trusts those keys (SSH hijacking)"),
                        "target": {**target, "owner": owner, "socket_ino": e.get("b")},
                        "fp_key": f"agent_hijack|{e.get('exe')}|{owner}|{user}"})
    return out


def status() -> dict:
    from arx.modules import selfprotect
    st = selfprotect.gate_status() or {}
    return {"loaded": st.get("kcover"), "why": st.get("kcover_why"), "modes": st.get("kcover_modes") or {},
            "enforcing": st.get("kcover_enforcing") or []}


BPF_LINK_GET_NEXT_ID = 31


def kernel_link_ids(limit: int = 4096) -> set[int] | None:
    """Los id de todos los enlaces BPF del núcleo (BPF_LINK_GET_NEXT_ID, 5.8+); None si este núcleo no enumera."""
    out: set[int] = set()
    cur = 0
    for _ in range(limit):
        try:
            nxt = b.next_id(BPF_LINK_GET_NEXT_ID, cur)
        except b.BpfError:
            return None
        if nxt is None:
            return out
        out.add(nxt)
        cur = nxt
    return out


def _fdinfo(fd: int) -> dict:
    """Lo que el núcleo dice de un descriptor BPF propio (/proc/self/fdinfo): prog_id, prog_tag, link_type…"""
    out: dict = {}
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii", errors="replace", newline="\n") as f:
            for line in textlines(f.read(4096)):
                k, _, v = line.partition(":")
                v = v.strip()
                out[k.strip()] = int(v) if v.isdigit() else v
    except OSError:
        return {}
    return out


def describe(loaded, modes: dict | None, enforcing, missing: dict | None = None, verified: dict | None = None,
             lesser: dict | None = None, held=()) -> str:
    """La línea de estado de verdad (revisión 0.1.2, S20): qué niega, qué solo apunta y qué carga sin la sesión de
    inicio (en ese núcleo, solo apunta aunque la configuración diga «enforce»). Revisión de L1 (#7, punto 5a): y lo que
    falta con su porqué, y cuántos enlaces se verificaron."""
    modes, enforcing = modes or {}, set(enforcing or ())
    out = []
    if verified and verified.get("total"):
        out.append(tr("shield {ok}/{total} verified", ok=verified.get("ok"), total=verified.get("total")))
    for h, why in sorted((missing or {}).items()):
        out.append(tr("missing: {h} → {why}", h=h, why=str(why)[:120]))
    for h in loaded or ():
        if modes.get(h) == "nolu":
            out.append(tr("{h} (records only: no login session on this kernel)", h=h))
        elif h in enforcing:
            out.append(tr("{h} (refuses)", h=h))
        else:
            out.append(tr("{h} (records)", h=h))
    for h, why in sorted((lesser or {}).items()):
        if modes.get(h) != "nolu":
            out.append(f"{h}: {str(why)[:200]}")
    return ", ".join(out + unitpowers.notes_text(held))
