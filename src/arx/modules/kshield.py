"""Arx · kshield — los límites del núcleo, cerrados en el núcleo (0.1.2 · límites, pista L1).

Encargo de Mauricio (fase de límites de 0.1.2): ningún límite se queda documentado. Diseño completo, con fuentes y
alternativas descartadas, en DevelopDocs/coord/0.1.2-lim-kernel-diseno.md. Lo que hace este módulo, ensamblado aquí
como el resto (sin libbpf ni clang; desplazamientos del BTF de ESTE núcleo; el verificador comprueba cada carga):

Programas que apuntan y deciden con la maquinaria de kguard (su clase de sesión, su registro y su política):
  · memexec (`bprm_check_security`, L1-1): ejecutar un fichero ANÓNIMO (memfd, O_TMPFILE o un fichero ya borrado de
    un tmpfs, ramfs o hugetlbfs: su inodo no tiene ningún nombre, i_nlink == 0) desde un servicio o una sesión que no
    administra se niega, también con Linux < 6.3 y con Docker/containerd, donde vm.memfd_noexec=2 no sirve. La única
    excepción es la que necesita runc (CVE-2019-5736): un memfd SELLADO contra escritura cuyo contenido es, byte a
    byte, el de un runtime conocido (resumen del propio núcleo con bpf_ima_file_hash, 5.18+; en núcleos sin él, lo
    compara el gate: sealedcopy). Conocido es el de un paquete, tal como lo instaló, o el de un motor en marcha mientras
    nadie lo reescriba en su sitio (ShieldMaps.as_first_seen).
  · mmapx (`mmap_file`, L1-1 y L1-4): dos reglas en el mismo gancho:
      - memmap: proyectar como código PRIVADO un fichero anónimo (lo que hace `ld.so /proc/self/fd/N`) es ejecutar un
        programa desde memoria sin execve: vm.memfd_noexec=2 tampoco lo para (medido en Debian 13: un memfd con
        MFD_NOEXEC_SEAL no se puede ejecutar, pero `ld.so /proc/self/fd/3` lo corre). Lo compartido (MAP_SHARED) no
        se toca: es el doble mapeo de un JIT (.NET, libffi) y el de UPX.
      - suidmap: un programa set-uid de root que corre para otra cuenta (euid 0, uid real distinto de 0) que proyecta
        como código un fichero que puede escribir alguien que no es root (dueño no root, escribible por grupo u otros,
        en un montaje nosuid, en FUSE, o anónimo). Es la forma común de PwnKit (gconv), Looney Tunables (CVE-2023-4911)
        y el sudo -R de CVE-2025-32463 (libnss del chroot del usuario), y de sus variantes futuras: el núcleo lo niega
        ANTES de que corra la primera instrucción del código inyectado.
  · memopen (`file_open`, L1-1, L1-2 y L1-3): tres reglas:
      - selfmem: abrir para escribir la MEMORIA PROPIA (/proc/self/mem): DDexec, ejecutar sin ningún fichero
        reescribiendo el propio código (el núcleo no llama a ptrace_access_check para uno mismo);
      - swapread: leer el swap (fichero con S_SWAPFILE o el dispositivo de bloques que está en /proc/swaps): ahí están
        las páginas de cualquier proceso;
      - credforge: ver credforge abajo.
  · credexec (`cred_prepare`, L1-3 y L1-4): credforge en cada fork, exec y cambio de credenciales.
  · memdev (`locked_down`, L1-2): un lockdown propio y por clase, sin las roturas del de serie: /proc/kcore y
    /dev/mem (y /dev/port), leer memoria del núcleo desde BPF (bpf_probe_read_kernel, que el verificador pide justo al
    cargar un programa que lo usa) y escribir en la memoria de otro proceso desde BPF (bpf_probe_write_user). Lo demás
    que el lockdown de serie cerraría (MSR, puertos de E/S, PCI, hibernar, kexec) se apunta.

credforge (L1-3, L1-4): coherencia de credenciales en tiempo real. El núcleo lleva, por hilo, la identidad que obtuvo
por un camino legítimo: la heredada en cada fork (tracepoint sched_process_fork, antes de que el hijo corra), la de cada
setuid/setresuid/setfsuid permitido (task_fix_setuid, en el mismo programa que lo decide) y la de cada exec de un
set-uid de root (bprm_committing_creds). En cada fork, exec, cambio de credenciales y apertura de fichero compara: una
credencial de root en un hilo que nunca llegó a root por ninguno de esos caminos fue cambiada en memoria (DirtyCred, un
commit_creds(prepare_kernel_cred(0)) de un exploit, una escritura directa en la cred). Se niega en la misma llamada y el
gate lo para. Los procesos anteriores a Arx se siembran con lo que tienen la primera vez que se ven (solo si nacieron
antes de la carga): un exploit que se hace root dentro de uno de ellos después de esa primera vez también se ve; los
que ya eran root al cargar se miran aparte (root_unexplained).

Programas que solo marcan (tracepoints, sin LSM: funcionan también sin `lsm=…,bpf`):
  · linaje (sched_process_fork/exit/exec, L1-8 y L1-9): marcas que el núcleo hereda en cada fork ANTES de que el hijo
    corra: la de retención (lo que lanza un proceso que Arx va a retener, aunque haga doble fork y quede huérfano en el
    microsegundo entre el SIGSTOP y la celda) y la de contenedor (un proceso que ejecutó algo dentro de un contenedor o
    de un chroot lo lleva para siempre: si después ejecuta con la raíz y el espacio de montajes del host, escapó,
    aunque haya salido de su cgroup, haya hecho doble fork o use el nsenter de su propia imagen).
  · agentes (socket_listen/socket_accept/sk_free_security, L1-5): un socket que escucha un ssh-agent, gpg-agent o el
    sshd que reenvía el agente (por el inodo de su ejecutable verificado) es un agente, se llame como se llame.
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import hashlib
import os
import stat
import struct
import threading
import time
import weakref

from arx import memo, runcmd
from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import bpfasks, fusefence, hookmode, kept, proctrace, rareasks, statsig, unitpowers, vitals
from arx.textio import textlines

# ── lo que se suma a kguard ───────────────────────────────────────────────────
HOOKS = {"memexec": "bpf_lsm_bprm_check_security", "mmapx": "bpf_lsm_mmap_file", "memopen": "bpf_lsm_file_open",
         "credexec": "bpf_lsm_cred_prepare", "memdev": "bpf_lsm_locked_down", "mprot": "bpf_lsm_file_mprotect",
         "heapx": "security_vm_enough_memory_mm", "sockfam": "bpf_lsm_socket_create",
         "autoload": "bpf_lsm_kernel_module_request", "bpfask": "bpf_lsm_bpf", "bpfprog": "bpf_lsm_bpf_prog",
         proctrace.HOOK: proctrace.TRAMPOLINE}
BY_RETURN = ("heapx",)       # sin gancho LSM que un programa pueda usar: por la propia función (fmod_ret), como resumeguard
# los tipos de registro (la clave del registro de kguard es tipo << 32 | pid); mmapx y memopen deciden el suyo
KIND = {"memexec": 9, "memmap": 10, "suidmap": 11, "swapread": 12, "selfmem": 13, "credforge": 14, "memdev": 15,
        "anonscript": 17, **{name: kind for name, (_bit, kind, _deny) in unitpowers.POWERS.items()}}
HOOK_KIND = {"memexec": 9, "mmapx": 10, "memopen": 12, "credexec": 14, "memdev": 15, "mprot": 16, "heapx": 16,
             "sockfam": 20, "autoload": 21, "bpfask": 22, "bpfprog": 22, proctrace.HOOK: 23}
ARGS = {"memexec": ("bprm",), "mmapx": ("file", "prot", "flags"), "memopen": ("file",), "credexec": ("old",),
        "memdev": ("what",), "mprot": ("vma", "prot"), "heapx": (),
        "sockfam": ("family", "type", "protocol", "kern"), "autoload": ("kmod_name",),
        "bpfask": ("cmd",), "bpfprog": ("prog",), proctrace.HOOK: ("child", "mode")}
# Bits de la política en el mapa `state` de kguard (los de kguard llegan a 16)
F_FILELESS, F_SUIDMAP, F_CREDFORGE, F_MEMDEV, F_SWAP = 32, 64, 128, 256, 512
F_STRICT_SVC = 1024       # con --enforce y la base madura: también a los servicios no aprendidos (BPF, swap)
F_DEVMEM_SVC = 2048       # núcleo sin CONFIG_STRICT_DEVMEM: /dev/mem da la RAM, también se niega a los servicios
F_POWERS = 4096           # los poderes por unidad (unitpowers), con lo aprendido ya terminado y fuera de una ventana
F_ENFORCE = {"memexec": F_FILELESS, "mmapx": F_FILELESS | F_SUIDMAP, "memopen": F_FILELESS | F_CREDFORGE | F_SWAP,
             "credexec": F_CREDFORGE, "memdev": F_MEMDEV, "mprot": F_POWERS, "heapx": F_POWERS,
             "sockfam": F_POWERS, "autoload": F_POWERS, "bpfask": F_POWERS, "bpfprog": F_POWERS,
             proctrace.HOOK: F_POWERS}
# La política por clase de quien llama (bit = 1 << clase de kguard: 0 desconocido, 1 servicio, 2 no administra,
# 3 administra): la calcula cada filtro y la deja en la pila (P)
C_UNKNOWN, C_SERVICE, C_NONADMIN, C_ADMIN = 1, 2, 4, 8
C_UNPROVEN = 1 << 5        # una cuenta que no se pudo comprobar a tiempo (kguard.CLS_UNPROVEN)
C_ALL = C_UNKNOWN | C_SERVICE | C_NONADMIN | C_ADMIN | C_UNPROVEN

# Las capacidades que se exceptúan por el ejecutable (mapa `exempt`: clave del ejecutable → bits)
X_RUNTIME, X_BPFREAD, X_KCORE, X_SWAP, X_DEVMEM, X_SELFMEM, X_AGENT = 1, 2, 4, 8, 16, 32, 64
X_PKGMGR = 128            # un gestor de paquetes de verdad: el freno de árboles valiosos no le cuenta
X_DISK = 256              # abrir en crudo los discos de coreguard.DISK (rawdisk): lo mira el conjunto fijado, no estos filtros
X_INTERP = 512            # un intérprete que no genera código por su cuenta (unitpowers): no exceptúa nada, dice que se le mire
X_SCRIPT = 1024           # uno que lee su programa de un fichero: lo mismo
X_FAMILY_SHIFT = 16       # y, en los bits 16-19, su familia (unitpowers.family): cómo se lee su línea de órdenes
EXEMPT_MAX = 1024
HASHES_MAX = 256
CREDEXP_MAX_CAP = 1 << 20
MARKS_MAX = 65536

# Sistemas de ficheros en memoria (s_magic) y otras constantes del núcleo (estables desde 2.6: include/uapi/linux/magic.h,
# fcntl.h, mman-common.h, mount.h y fs.h)
TMPFS_MAGIC, RAMFS_MAGIC, HUGETLBFS_MAGIC = 0x01021994, 0x858458F6, 0x958458F6
PROC_SUPER_MAGIC, FUSE_SUPER_MAGIC = 0x9FA0, 0x65735546
F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE = 0x2, 0x4, 0x8
SEALED = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE
PROT_EXEC, MAP_TYPE, MAP_PRIVATE = 0x4, 0x0F, 0x02
VM_EXEC = 0x4
READ_IMPLIES_EXEC = 0x0400000      # la marca de `personality`: lo que se puede leer se puede ejecutar
MNT_NOSUID = 0x1
S_ISUID = 0o4000
S_SWAPFILE = 1 << 8
FMODE_READ, FMODE_WRITE, FMODE_EXEC = 0x1, 0x2, 0x20
HELPER_CURRENT_TASK = 35
HELPER_CURRENT_CGROUP = 80
HELPER_PROBE_READ_KERNEL = 113
HELPER_CURRENT_TASK_BTF = 158
HELPER_KTIME_BOOT = 125
HELPER_IMA_FILE_HASH = 193
HELPER_INODE_STORAGE_GET, HELPER_SEND_SIGNAL, HELPER_RINGBUF_OUTPUT = 145, 109, 130
HELPER_SEND_SIGNAL_THREAD = 117
BPF_F_SLEEPABLE = 1 << 4
BPF_F_NO_PREALLOC = 1
BPF_PROG_TYPE_RAW_TRACEPOINT = 17
LOCKDOWN_DENY = ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM", "LOCKDOWN_BPF_READ_KERNEL", "LOCKDOWN_BPF_WRITE_USER")
# revisión de L1 (#17): sin HIBERNATION (systemd-logind lo pregunta en cada CanHibernate) ni KEXEC (lo mira modguard)
# 0.1.2: y con la autoprotección puesta, sin ventana: las sondas desde una sesión (una kprobe, y las que se escriben en
# tracefs, que leen la memoria del núcleo y la del proceso que miran), e hibernar (la imagen de la memoria se queda en
# el disco)
LOCKDOWN_PROBES = ("LOCKDOWN_KPROBES", "LOCKDOWN_TRACEFS")
LOCKDOWN_LOCKED = (*LOCKDOWN_PROBES, "LOCKDOWN_HIBERNATION")
LOCKDOWN_RECORD = ("LOCKDOWN_IOPORT", "LOCKDOWN_MSR", "LOCKDOWN_PCI_ACCESS", "LOCKDOWN_MMIOTRACE", "LOCKDOWN_ACPI_TABLES", "LOCKDOWN_TIOCSSERIAL",
                   "LOCKDOWN_MODULE_PARAMETERS", "LOCKDOWN_EFI_TEST", "LOCKDOWN_XMON_WR", "LOCKDOWN_DBG_WRITE_KERNEL",
                   "LOCKDOWN_DBG_READ_KERNEL")

# La pila de los filtros (por debajo de lo que usa kguard: su zona acaba en -336)
P = -344                  # la política por clase de este evento (C_*)
DK = -352                 # el tipo de registro de este evento (KIND)
EK = -376                 # la clave del ejecutable de quien llama: [-376, -352) (24 bytes)
SC = -384                 # para leer con probe_read (8 bytes)
HB = -448                 # el resumen del fichero (64 bytes: SHA-512 como mucho)
CK = -456                 # una clave de 8 bytes
CV = -464                 # un valor de 8 bytes
PK = HB                   # la clave de un par (ejecutable, biblioteca) de suidmap (48 bytes): quien la usa no resume nada. La pila
#                           no pasa de 480: las funciones de un programa necesitan los otros 32
# verificación de 5e578fe: una excepción (X_KCORE, X_DEVMEM, X_BPFREAD, X_SWAP, el runtime por su inodo) vale para un
# servicio o un administrador, nunca para una sesión que no administra. El filtro no sabe aún la clase: deja la política
# solo para C_NONADMIN y este bit en [P]; kguard, ya con la clase, deja pasar sin registro a las demás
PX_EXEMPT = 1 << 8
# La copia sellada que ejecuta un runtime verificado, donde el núcleo no resume ficheros (sin bpf_ima_file_hash, o sin
# IMA) o su resumen no es el de uno de este equipo (el de dentro de un contenedor): la compara el gate antes de que corra nada de ella (sealedcopy), y lo que resulte queda en su propio inodo
PX_ASK = 1 << 9
COPY_OK, COPY_NO = 1, 2                   # cualquier otro valor: desde cuándo espera (ktime, ns); 0, aún no se preguntó
COPY_WAIT_NS = 2_000_000_000              # lo que espera, como mucho, y lo que vale el último latido de quien contesta
COPY_ASK = 24                             # lo que se le pregunta: tgid, inodo, dispositivo << 32 | padre
# Entre una vuelta y la siguiente pasa esto dentro del programa, para que la espera sean pocas llamadas: mira el reloj de 64
# en 64 veces (el verificador recorre cada vuelta del bucle), con un tope de vueltas
COPY_PAUSE_NS, PAUSE_READS, PAUSE_ROUNDS = 250_000, 64, 200
STEPS = 4096                              # vueltas que da, como mucho, una función llamada por bpf_for_each_map_elem
ERESTARTNOINTR = 513
SIGSTOP, SIGKILL, SIGCONT = 19, 9, 18
STOP_BIT = 1 << SIGSTOP - 1
SOFT_STOPS = 20, 21, 22                   # SIGTSTP, SIGTTIN y SIGTTOU: se pueden bloquear y atender
SIGNAL_STOP_STOPPED = 1                   # signal_struct.flags: el proceso entero está parado
RB_FORCE_WAKEUP = 2
# 0.1.2: con la autoprotección puesta, la memoria del núcleo pide la ventana a cualquier sesión, administre o no (una
# cuenta de administración robada no saca de ella nada de Arx). El filtro no sabe la clase: lo deja dicho en [P], y
# kguard suma las sesiones a lo que ya se niega. PX_USER: corre en user.slice; PX_UNIT: lo que arrancó systemd desde una
# unidad que Arx no conoce (unithome, knownunits), que sigue la regla de una sesión
PX_LOCK, PX_USER, PX_UNIT = 1 << 10, 1 << 11, 1 << 12
PX_SVC = 1 << 13          # esto es solo cosa de servicios (unitpowers): lo de una sesión ni se apunta
C_UNIT = 1 << 4
LOCK_HIBERNATES = 2       # en el primer campo: puede hibernar sin ventana (coreguard)
LOCK_UNITS = 4            # y las unidades conocidas ya están dichas
UH = -504                 # lo de unithome.placed: [-504, -480)
LOCK_VALUE = 40           # ¿puesta?, la ventana más larga (hasta), sesión que la abrió (loginuid|ses<<32), hasta, user.slice
PV = -480                 # (cred nueva, identidad) pendiente de un setuid: [-480, -464) (solo en setuid, sin suidmap)


def _lsh(dst: int, imm: int) -> bytes:
    return b.insn(0x67, dst, 0, 0, imm)


def _or_imm(dst: int, imm: int) -> bytes:
    return b.insn(0x47, dst, 0, 0, imm)


def _and_reg(dst: int, src: int) -> bytes:
    return b.insn(0x5F, dst, src)


def _ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def _ldx_b(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x71, dst, src, off)


def _probe(dst_off: int, size: int, src_reg: int) -> list:
    """bpf_probe_read_kernel(fp+dst_off, size, src_reg). Usa r1-r3; r0 = el resultado."""
    return [b.mov_reg(3, src_reg), b.mov_reg(1, 10), b.add_imm(1, dst_off), b.mov_imm(2, size),
            b.call(HELPER_PROBE_READ_KERNEL)]


# ── BTF ──────────────────────────────────────────────────────────────────────
def enum_values(btf: b.BTF, name: str) -> dict[str, int]:
    """Los valores de un enum del núcleo por su nombre (lockdown_reason cambia de orden entre versiones)."""
    out: dict[str, int] = {}
    for _tid, (noff, kind, vlen, _size, at, _kf) in enumerate(btf.types):
        if kind == 6 and noff and btf.name(noff) == name:
            for i in range(vlen):
                n, v = struct.unpack_from("<Ii", btf.data, at + 8 * i)
                out[btf.name(n)] = v
            break
    return out


def offsets(btf: b.BTF) -> dict:
    """Lo que estos programas necesitan de ESTE núcleo (None donde falta)."""
    m = btf.member
    out = {"bprm_file": m("linux_binprm", "file"), "bprm_cred": m("linux_binprm", "cred"),
           "bprm_executable": m("linux_binprm", "executable"),
           "f_path": m("file", "f_path"), "path_mnt": m("path", "mnt"), "mnt_flags": m("vfsmount", "mnt_flags"),
           "task_flags": m("task_struct", "flags"), "task_ptrace": m("task_struct", "ptrace"),
           "i_nlink": m("inode", "i_nlink") if m("inode", "i_nlink") is not None else m("inode", "__i_nlink"),
           "i_flags": m("inode", "i_flags"), "i_link": m("inode", "i_link"), "i_size": m("inode", "i_size"),
           "i_generation": m("inode", "i_generation"), "task_sessionid": m("task_struct", "sessionid"),
           "vma_flags": m("vm_area_struct", "vm_flags"), "vma_file": m("vm_area_struct", "vm_file"),
           "vmf_vma": m("vm_fault", "vma"), "d_flags": m("dentry", "d_flags"), "f_flags": m("file", "f_flags"),
           # ktrees-map: las proyecciones compartidas con escritura que siguen vivas (address_space.i_mmap_writable)
           "f_mapping": m("file", "f_mapping"), "mapping_host": m("address_space", "host"),
           # las cuentas de un espacio de usuarios cuentan como su dueño (el de nivel 1, si no es root)
           "cred_user_ns": m("cred", "user_ns"), "ns_parent": m("user_namespace", "parent"),
           "ns_level": m("user_namespace", "level"), "ns_owner": m("user_namespace", "owner"),
           "mmap_writable": m("address_space", "i_mmap_writable"), "i_mapping": m("inode", "i_mapping"),
           "bf_user_path": m("backing_file", "user_path"), "backing_file_tid": btf.find(btf.KIND_STRUCT, "backing_file"),
           "kf_rdonly_cast": btf.find(btf.KIND_FUNC, "bpf_rdonly_cast"),
           "d_sb": m("dentry", "d_sb"),
           "prog_type": m("bpf_prog", "type"), "prog_attach": m("bpf_prog", "expected_attach_type"),
           "prog_len": m("bpf_prog", "len"), "prog_aux": m("bpf_prog", "aux"),
           "aux_func": m("bpf_prog_aux", "attach_func_name"),
           "prog_override": btf.bit("bpf_prog", "kprobe_override"),
           "dcache_disconnected": enum_values(btf, "dentry_flags").get("DCACHE_DISCONNECTED", DCACHE_DISCONNECTED),
           "s_magic": m("super_block", "s_magic"),
           "seals": m("shmem_inode_info", "seals"), "shmem_vfs": m("shmem_inode_info", "vfs_inode"),
           "proc_pid": m("proc_inode", "pid"), "proc_vfs": m("proc_inode", "vfs_inode"),
           "pid_numbers": m("pid", "numbers"), "upid_nr": m("upid", "nr"), "pid_tasks": m("pid", "tasks"),
           "task_pid_links": m("task_struct", "pid_links"),
           "task_cred": m("task_struct", "cred"), "real_cred": m("task_struct", "real_cred"),
           "task_pid": m("task_struct", "pid"), "task_fs": m("task_struct", "fs"),
           "real_parent": m("task_struct", "real_parent"),
           "nsproxy": m("task_struct", "nsproxy"), "thread_pid": m("task_struct", "thread_pid"),
           "pid_level": m("pid", "level"), "fs_root": m("fs_struct", "root"),
           "mnt_ns": m("nsproxy", "mnt_ns"), "mntns_inum": _mntns_inum(btf),
           "vfs_sb": m("vfsmount", "mnt_sb"), "sock_sk": m("socket", "sk"),
           "file_hash": "BPF_FUNC_ima_file_hash" in enum_values(btf, "bpf_func_id"),       # 5.18+
           "lockdown": enum_values(btf, "lockdown_reason"), "map_id": m("bpf_map", "id"),
           # revisión de L1 (#16): el idmap del montaje (6.3+: mnt_idmap; 5.12-6.2: mnt_userns; antes no hay)
           "mnt_idmap": m("vfsmount", "mnt_idmap") if m("vfsmount", "mnt_idmap") is not None else
           m("vfsmount", "mnt_userns")}
    out.update(_ctime(btf))
    out.update(stop_offsets(btf))
    out.update(unitpowers.offsets(btf))
    out.update(proctrace.offsets(btf))
    out.update(_mkdir_proto(btf))
    out.update(hookmode.map_offsets(btf))
    out.update(btrfs_offsets(btf) if getattr(btf, "data", None) else {})
    return out


STOP_FIELDS = ("pending", "sig", "signal", "shared", "stopping", "s_flags")


def stop_offsets(btf: b.BTF) -> dict:
    """Las señales pendientes de un hilo y de su proceso, y si alguien lo está parando (`repeat_call`)."""
    m = btf.member
    return dict(zip(STOP_FIELDS, (m("task_struct", "pending"), m("sigpending", "signal"), m("task_struct", "signal"),
                                  m("signal_struct", "shared_pending"), m("signal_struct", "group_stop_count"),
                                  m("signal_struct", "flags"))))


def repeat_call(off: dict, task: int, slot: int, refused: str, stuck: str | None = None, p: str = "") -> list:
    """Que la llamada en curso se repita desde el principio: devuelve -ERESTARTNOINTR, y como para eso el núcleo pide que haya algo
    pendiente al volver, deja una parada en el hilo que se retira en el acto.

    Retirar una parada (SIGCONT) retira todas las del proceso, también las que mandó otro. Por eso, con la propia ya puesta, se
    mira si hay alguna más: si otro lo está parando, la propia se queda y el proceso para, que es lo que se le pedía; al
    reanudarlo se van las dos y la llamada se repite. Las que pueden estar bloqueadas o tener quien las atienda (SOFT_STOPS)
    se vuelven a mandar tras retirar la propia, y siguen pendientes. Entre mirar y retirar queda un instante: lo que otro mande
    justo ahí se retira con la propia. Medido en 6.8 con paradas en momentos al azar de la espera: 17 de 20000 (0,09 %) con
    SIGSTOP y 27 de 32924 (0,08 %) con SIGTSTP bloqueada. Un proceso ya parado, que solo se mueve porque lo lleva un depurador, se
    queda parado: ahí no se manda SIGCONT.

    El registro `task` = la tarea; usa r0-r5, r7 y los 8 bytes de pila de `slot`. A `refused` si no se pudo ni empezar; a `stuck`, si lo
    hay, si la parada propia no se deja retirar. `p`: delante de sus etiquetas."""
    soft = sum(1 << n - 1 for n in SOFT_STOPS)
    out = [b.ldx_dw(2, task, off["signal"]), ("jeq_imm", 2, 0, refused),
           b.ldx_dw(1, task, off["pending"] + off["sig"]), ("jset_imm", 1, STOP_BIT, f"{p}restart"),      # este hilo ya va a parar
           b.mov_imm(1, SIGSTOP), b.call(HELPER_SEND_SIGNAL_THREAD), ("jne_imm", 0, 0, refused),
           b.ldx_dw(7, task, off["pending"] + off["sig"]), b.and_imm(7, soft),
           b.ldx_dw(2, task, off["signal"]), ("jeq_imm", 2, 0, f"{p}restart"),
           b.ldx_dw(1, 2, off["shared"] + off["sig"]), b.mov_reg(3, 1), b.and_imm(3, soft), b.stx_dw(10, 3, slot),
           ("jset_imm", 1, STOP_BIT, f"{p}restart"),
           b.ldx_w(1, 2, off["stopping"]), ("jne_imm", 1, 0, f"{p}restart"),
           b.ldx_w(1, 2, off["s_flags"]), ("jset_imm", 1, SIGNAL_STOP_STOPPED, f"{p}restart"),
           *[b.mov_imm(1, SIGCONT), b.call(HELPER_SEND_SIGNAL), ("jeq_imm", 0, 0, f"{p}back")] * 3,
           *([("ja", stuck)] if stuck else []),
           f"{p}back"]
    for n in SOFT_STOPS:
        out += [("jset_imm", 7, 1 << n - 1, f"{p}own{n}"), ("ja", f"{p}noown{n}"),
                f"{p}own{n}", b.mov_imm(1, n), b.call(HELPER_SEND_SIGNAL_THREAD), f"{p}noown{n}",
                b.ldx_dw(1, 10, slot), ("jset_imm", 1, 1 << n - 1, f"{p}all{n}"), ("ja", f"{p}noall{n}"),
                f"{p}all{n}", b.mov_imm(1, n), b.call(HELPER_SEND_SIGNAL), f"{p}noall{n}"]
    return out + [f"{p}restart", b.mov_imm(0, -ERESTARTNOINTR), b.exit_()]


def _mkdir_proto(btf: b.BTF) -> dict:
    """vfs_mkdir, para el fexit que apunta los directorios nuevos: dónde va el dentry, cuántos parámetros (el retorno
    va detrás) y si devuelve un puntero (6.15+: el dentry creado, o ERR_PTR) o un int (0 si se creó). Cambió de firma
    (5.12: mnt_userns delante; 6.3: mnt_idmap): todo sale del BTF."""
    tid = btf.find(btf.KIND_FUNC, "vfs_mkdir")
    if tid is None or not 0 < btf.types[tid][3] < len(btf.types):
        return {}
    _n, kind, vlen, ret, at, _f = btf.types[btf.types[tid][3]]
    if kind != 13:
        return {}
    names = [btf.name(struct.unpack_from("<II", btf.data, at + 8 * i)[0]) for i in range(vlen)]
    if "dentry" not in names:
        return {}
    for _ in range(8):   # typedef, volatile, const, restrict
        if not 0 < ret < len(btf.types) or btf.types[ret][1] not in (8, 9, 10, 11):
            break
        ret = btf.types[ret][3]
    kind = btf.types[ret][1] if 0 < ret < len(btf.types) else 0
    if kind not in (1, 2):
        return {}
    return {"mkdir_dentry": names.index("dentry"), "mkdir_nargs": vlen, "mkdir_ret_ptr": kind == 2}


def _mntns_inum(btf: b.BTF) -> int | None:
    ns = btf.member("mnt_namespace", "ns")
    inum = btf.member("ns_common", "inum")
    return None if ns is None or inum is None else ns + inum


def _ctime(btf: b.BTF) -> dict:
    """El ctime del inodo según la versión: i_ctime_sec/i_ctime_nsec (6.11+), __i_ctime (6.6-6.10) o i_ctime (antes),
    estos dos como timespec64 (tv_sec de 8 bytes, tv_nsec de 8)."""
    m = btf.member
    sec, nsec = m("inode", "i_ctime_sec"), m("inode", "i_ctime_nsec")
    if sec is not None and nsec is not None:
        return {"ctime_sec": sec, "ctime_nsec": nsec, "ctime_nsec_w": 4}
    ts = m("inode", "__i_ctime")
    if ts is None:
        ts = m("inode", "i_ctime")
    tv_sec, tv_nsec = m("timespec64", "tv_sec"), m("timespec64", "tv_nsec")
    if ts is None or tv_sec is None or tv_nsec is None:
        return {"ctime_sec": None, "ctime_nsec": None, "ctime_nsec_w": 0}
    return {"ctime_sec": ts + tv_sec, "ctime_nsec": ts + tv_nsec, "ctime_nsec_w": 8}


EXE_FIELDS = ("mm", "exe_file", "f_inode", "i_ino", "i_sb", "s_dev", "ctime_sec", "ctime_nsec")
CHANGED_FIELDS = ("d_inode", "i_ino", "i_sb", "s_dev", "ctime_sec", "ctime_nsec")      # los de exe_changed_program


def needs(hook: str) -> tuple:
    """Los desplazamientos (de kguard.offsets más los de aquí) sin los que cada programa no se ensambla."""
    common = EXE_FIELDS + ("f_path", "path_dentry", "d_name", "qstr_name")
    return {"memexec": common + ("bprm_file", "i_nlink", "s_magic", "seals", "shmem_vfs", "real_parent", "tgid"),
            "mmapx": common + ("i_nlink", "s_magic", "seals", "shmem_vfs", "task_cred", "cred_uid", "cred_euid",
                               "i_uid", "i_mode", "path_mnt", "mnt_flags"),
            "memopen": common + ("f_mode", "i_mode", "i_rdev", "i_flags", "s_magic", "proc_pid", "proc_vfs", "i_uid",
                                 "pid_tasks", "task_pid_links",
                                 "pid_numbers", "upid_nr", "real_cred", "cred_uid", "cred_euid", "cred_suid",
                                 "cred_fsuid", "task_pid", "start_boottime"),
            "credexec": ("real_cred", "cred_uid", "cred_euid", "cred_suid", "cred_fsuid", "task_pid",
                         "start_boottime"),
            "memdev": EXE_FIELDS,
            "mprot": common + ("vma_flags", "vma_file", "i_nlink") + unitpowers.OFFSETS,
            "heapx": common + ("personality",) + unitpowers.OFFSETS,
            proctrace.HOOK: EXE_FIELDS + proctrace.OFFSETS + unitpowers.OFFSETS,
            "bpfask": (), "bpfprog": bpfasks.OFFSETS + unitpowers.OFFSETS,
            **dict.fromkeys(rareasks.HOOKS, rareasks.OFFSETS + unitpowers.OFFSETS)}[hook]


# ── trozos comunes ───────────────────────────────────────────────────────────
def _ctime_nsec(off: dict, inode_reg: int, slot: int) -> list:
    """[slot, slot+4) = los nanosegundos del ctime de ese inodo, como los da stat. Desde Linux 6.13 el bit de arriba solo
    dice que alguien preguntó por él (I_CTIME_QUERIED: marcas de tiempo de varios granos): no es parte del ctime. Usa r2."""
    if off["ctime_nsec_w"] == 4:
        return [b.ldx_w(2, inode_reg, off["ctime_nsec"]), b.and_imm(2, 0x7FFFFFFF), b.stx_w(10, 2, slot)]
    return [b.ldx_dw(2, inode_reg, off["ctime_nsec"]), b.stx_w(10, 2, slot)]


def exe_key(off: dict, slot: int, fail: str, task_reg: int | None = None) -> list:
    """[slot, slot+24) = la clave del ejecutable de quien llama: (i_ino u64, s_dev u32, ctime nsec u32, ctime sec u64).
    El ctime separa dos ficheros con el mismo número de inodo en el mismo superbloque (subvolúmenes de btrfs, L1-7) y
    cambia con cualquier cambio de metadatos (setcap, chmod, un enlace): la clave de algo que root retocó ya no vale
    hasta que el gate la vuelva a comprobar. Usa r0-r2; sin ejecutable (un hilo del núcleo), a `fail`."""
    out = [] if task_reg is not None else [b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, fail)]
    src = task_reg if task_reg is not None else 0
    out += [b.ldx_dw(1, src, off["mm"]), ("jeq_imm", 1, 0, fail),
            b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, fail),
            b.ldx_dw(1, 1, off["f_inode"]), ("jeq_imm", 1, 0, fail),
            b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, slot),
            b.ldx_dw(2, 1, off["ctime_sec"]), b.stx_dw(10, 2, slot + 16)]
    out += [*_ctime_nsec(off, 1, slot + 12),
            b.ldx_dw(1, 1, off["i_sb"]), ("jeq_imm", 1, 0, fail),
            b.ldx_w(2, 1, off["s_dev"]), b.stx_w(10, 2, slot + 8)]
    return out


def inode_key(off: dict, inode_reg: int, slot: int, fail: str) -> list:
    """[slot, slot+24) = la clave (ino, s_dev, ctime nsec, ctime sec) de ESE inodo, como exe_key. Usa r1-r2."""
    return [b.ldx_dw(2, inode_reg, off["i_ino"]), b.stx_dw(10, 2, slot),
            b.ldx_dw(2, inode_reg, off["ctime_sec"]), b.stx_dw(10, 2, slot + 16),
            *_ctime_nsec(off, inode_reg, slot + 12),
            b.ldx_dw(1, inode_reg, off["i_sb"]), ("jeq_imm", 1, 0, fail),
            b.ldx_w(2, 1, off["s_dev"]), b.stx_w(10, 2, slot + 8)]


def exempt(off: dict, fds: dict, bit: int, yes: str, tag: str) -> list:
    """Si el ejecutable de quien llama tiene `bit` en el mapa `exempt`, a `yes`. Usa r0-r3."""
    if "exempt" not in fds:
        return []
    return [*exe_key(off, EK, f"{tag}_no"),
            b.ld_map_fd(1, fds["exempt"]), b.mov_reg(2, 10), b.add_imm(2, EK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, f"{tag}_no"), b.ldx_dw(1, 0, 0), b.and_imm(1, bit), ("jne_imm", 1, 0, yes),
            f"{tag}_no"]


def _name_to_comm2(off: dict, file_reg: int, tag: str) -> list:
    """comm2 del registro = el nombre del fichero (16 bytes de file->f_path.dentry->d_name.name; «memfd:…» para un
    memfd). Usa r1-r3."""
    from arx.modules import kguard as k
    return [b.mov_reg(3, file_reg), b.add_imm(3, off["f_path"] + off["path_dentry"]),
            *_probe(SC, 8, 3), ("jne_imm", 0, 0, f"{tag}_nn"),
            b.ldx_dw(3, 10, SC), ("jeq_imm", 3, 0, f"{tag}_nn"), b.add_imm(3, off["d_name"] + off["qstr_name"]),
            *_probe(SC, 8, 3), ("jne_imm", 0, 0, f"{tag}_nn"),
            b.ldx_dw(3, 10, SC), ("jeq_imm", 3, 0, f"{tag}_nn"),
            *_probe(k.V + k.O_COMM2, 15, 3),
            f"{tag}_nn"]


def _zero_out() -> list:
    """a, b y comm2 del registro a cero (lo que el filtro rellena después)."""
    from arx.modules import kguard as k
    return [b.st_dw(10, k.V + k.O_A, 0), b.st_dw(10, k.V + k.O_B, 0), b.st_dw(10, k.V + k.O_COMM2, 0),
            b.st_dw(10, k.V + k.O_COMM2 + 8, 0)]


def _exempted(fds: dict, flag: int, tag: str, done: str) -> list:
    """El camino de una excepción: la política solo para quien no administra, más PX_EXEMPT. Salta a `done`."""
    return [*_policy(fds, flag, C_NONADMIN, tag), b.ldx_dw(1, 10, P), _or_imm(1, PX_EXEMPT), b.stx_dw(10, 1, P),
            ("ja", done)]


def _policy(fds: dict, flag: int, mask: int, tag: str, extra: tuple = ()) -> list:
    """[P] = `mask` si la política tiene `flag` en el mapa `state` de kguard (y, por cada (bit, clases) de `extra`, se
    suman esas clases si el bit está); si no, 0 (solo se apunta). Usa r0-r3."""
    out = [b.st_dw(10, P, 0), b.st_w(10, CK, 0),
           b.ld_map_fd(1, fds["state"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, f"{tag}_pol"), b.ldx_dw(1, 0, 0), b.mov_reg(2, 1), b.and_imm(2, flag),
           ("jeq_imm", 2, 0, f"{tag}_pol"), b.mov_imm(3, mask)]
    for i, (bit, classes) in enumerate(extra):
        out += [b.mov_reg(2, 1), b.and_imm(2, bit), ("jeq_imm", 2, 0, f"{tag}_x{i}"), _or_imm(3, classes),
                f"{tag}_x{i}"]
    return out + [b.stx_dw(10, 3, P), f"{tag}_pol"]


def _svc_policy(off: dict, fds: dict, flag: int, tag: str) -> list:
    """Revisión de L1 (#4): lo que se niega a un SERVICIO en BPF que lee el núcleo y en el swap. Siempre (con `flag`),
    si su programa lo puede haber puesto alguien que no es root o vive en memoria (dueño no root, escribible por grupo u
    otros, borrado, en un tmpfs): eso es inequívoco. Con F_STRICT_SVC (--enforce y la base madura), además lo no aprendido
    del host; en un contenedor (espacio de pids propio) solo se apunta: la clave de su programa cambia en cada arranque
    del contenedor y lo juzga el barrido por su imagen. Se suma a [P]. Usa r0-r3."""
    if any(off.get(f) is None for f in ("mm", "exe_file", "f_inode", "i_uid", "i_mode", "i_nlink", "i_sb", "s_magic",
                                        "thread_pid", "pid_level")):
        return []
    return [
        b.st_w(10, CK, 0), b.ld_map_fd(1, fds["state"]), b.mov_reg(2, 10), b.add_imm(2, CK),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, f"{tag}_sv_end"), b.ldx_dw(1, 0, 0),
        b.mov_reg(2, 1), b.and_imm(2, flag), ("jeq_imm", 2, 0, f"{tag}_sv_end"),
        b.stx_dw(10, 1, CV),                                                 # [CV] = las banderas
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, f"{tag}_sv_end"), b.mov_reg(3, 0),
        b.ldx_dw(1, 3, off["mm"]), ("jeq_imm", 1, 0, f"{tag}_sv_end"),
        b.ldx_dw(1, 1, off["exe_file"]), ("jeq_imm", 1, 0, f"{tag}_sv_end"),
        b.ldx_dw(1, 1, off["f_inode"]), ("jeq_imm", 1, 0, f"{tag}_sv_end"),
        b.ldx_w(2, 1, off["i_uid"]), ("jne_imm", 2, 0, f"{tag}_sv_deny"),
        _ldx_h(2, 1, off["i_mode"]), b.and_imm(2, 0o022), ("jne_imm", 2, 0, f"{tag}_sv_deny"),
        # «en memoria» es un tmpfs, un ramfs o un hugetlbfs (memfd, MFD_HUGETLB), borrado o no. Un programa borrado de un
        # disco (nlink 0) es lo normal tras actualizar su paquete con el servicio en marcha: no es inequívoco
        # (verificación de 5e578fe)
        b.ldx_dw(1, 1, off["i_sb"]), ("jeq_imm", 1, 0, f"{tag}_sv_end"),
        b.ldx_dw(2, 1, off["s_magic"]), ("jeq32_imm", 2, TMPFS_MAGIC, f"{tag}_sv_deny"),
        ("jeq32_imm", 2, RAMFS_MAGIC, f"{tag}_sv_deny"), ("jeq32_imm", 2, HUGETLBFS_MAGIC, f"{tag}_sv_deny"),
        b.ldx_dw(1, 10, CV), b.and_imm(1, F_STRICT_SVC), ("jeq_imm", 1, 0, f"{tag}_sv_end"),
        b.ldx_dw(1, 3, off["thread_pid"]), ("jeq_imm", 1, 0, f"{tag}_sv_end"),
        b.ldx_w(2, 1, off["pid_level"]), ("jne_imm", 2, 0, f"{tag}_sv_end"),   # en un contenedor: solo se apunta
        f"{tag}_sv_deny",
        b.ldx_dw(2, 10, P), _or_imm(2, C_SERVICE), b.stx_dw(10, 2, P),
        f"{tag}_sv_end",
    ]


def _kind(kind: int) -> list:
    return [b.st_dw(10, DK, kind)]


def _anon_check(off: dict, inode_reg: int, no: str, tag: str) -> list:
    """¿Es un fichero ANÓNIMO? i_nlink == 0 en un tmpfs, ramfs o hugetlbfs (un memfd vive en el tmpfs interno del
    núcleo sin nombre; un O_TMPFILE o un fichero borrado de /dev/shm igual). Si no, a `no`. Deja el superbloque en r4.
    Usa r2-r4."""
    return [b.ldx_w(2, inode_reg, off["i_nlink"]), ("jne_imm", 2, 0, no),
            b.ldx_dw(4, inode_reg, off["i_sb"]), ("jeq_imm", 4, 0, no),
            b.ldx_dw(2, 4, off["s_magic"]),
            ("jeq32_imm", 2, TMPFS_MAGIC, f"{tag}_anon"), ("jeq32_imm", 2, RAMFS_MAGIC, f"{tag}_anon"),
            ("jeq32_imm", 2, HUGETLBFS_MAGIC, f"{tag}_anon"), ("ja", no),
            f"{tag}_anon"]


def _sealed(off: dict, inode_reg: int, no: str, tag: str) -> list:
    """¿Está sellado contra escritura, encogimiento y crecimiento (F_SEAL_WRITE|SHRINK|GROW)? Solo un memfd puede
    tener sellos (shmem_inode_info.seals, fuera del struct inode: con probe_read); un fichero de un tmpfs montado los
    tiene todos menos SEAL_SEAL… no: nace con F_SEAL_SEAL y sin los demás. Si no, a `no`. Usa r0-r4 (el superbloque
    en r4)."""
    return [b.ldx_dw(2, 4, off["s_magic"]), ("jne32_imm", 2, TMPFS_MAGIC, no),
            b.mov_reg(4, inode_reg), b.add_imm(4, off["seals"] - off["shmem_vfs"]),
            b.st_dw(10, SC, 0), *_probe(SC, 4, 4), ("jne_imm", 0, 0, no),
            b.ldx_w(2, 10, SC), b.and_imm(2, SEALED), ("jne_imm", 2, SEALED, no)]


def _runtime_ok(off: dict, fds: dict, file_reg: int, inode_reg: int, yes: str, tag: str,
                sleepable: bool, ask: str | None = None) -> list:
    """La excepción de runc (CVE-2019-5736): sellado y con el contenido de un runtime verificado, resumido por el propio
    núcleo (solo en un programa dormible con bpf_ima_file_hash). Guarda el inodo aceptado en `anon_ok` para que el mapeo
    del cargador del núcleo no lo vuelva a resumir. Donde el núcleo no resume (sin el ayudante, o -EOPNOTSUPP: sin IMA)
    o ese resumen no es el de un runtime de este equipo (el de un Docker dentro de un contenedor), a `ask` si quien lo
    ejecuta es un runtime verificado (por su inodo): el contenido lo compara el gate con el de ese programa.
    Usa r0-r5, r8 (inodo en `inode_reg`, fichero en `file_reg`: registros que se conservan, r6-r9)."""
    hashed = sleepable and "hashes" in fds
    if not hashed and not ask:
        return []
    out = [*_sealed(off, inode_reg, f"{tag}_rt_no", tag)]
    if hashed:
        out += [*[b.st_dw(10, HB + i, 0) for i in range(0, 64, 8)],
                b.mov_reg(1, file_reg), b.mov_reg(2, 10), b.add_imm(2, HB), b.mov_imm(3, 64),
                # revisión de L1 (#13): un resumen que falla no es una excepción
                b.call(HELPER_IMA_FILE_HASH), ("jgt_imm", 0, 0x7FFFFFFF, f"{tag}_rt_err" if ask else f"{tag}_rt_no"),
                b.ld_map_fd(1, fds["hashes"]), b.mov_reg(2, 10), b.add_imm(2, HB), b.call(b.HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, f"{tag}_rt_yes"), ("ja", f"{tag}_rt_who" if ask else f"{tag}_rt_no"),
                *([f"{tag}_rt_err", ("jne_imm", 0, -95, f"{tag}_rt_no"), f"{tag}_rt_who"] if ask else [])]
    if ask:
        out += [*exempt(off, fds, X_RUNTIME, ask, f"{tag}_rx"), ("ja", f"{tag}_rt_no")]
    if hashed:
        out += [f"{tag}_rt_yes"]
        if "anon_ok" in fds:
            out += [b.stx_dw(10, inode_reg, CK), b.ldx_dw(2, inode_reg, off["i_ino"]), b.stx_dw(10, 2, CV),
                    b.ld_map_fd(1, fds["anon_ok"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.mov_reg(3, 10),
                    b.add_imm(3, CV), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]
        out += [("ja", yes)]
    return out + [f"{tag}_rt_no"]


def _copy_key(off: dict, inode_reg: int) -> list:
    """[HB + 32, HB + 48): ese inodo y su dispositivo, la clave de `copies` sin almacén de los inodos. Usa r1 y r2."""
    return [b.ldx_dw(2, inode_reg, off["i_ino"]), b.stx_dw(10, 2, HB + 32), b.mov_imm(1, 0),
            b.ldx_dw(2, inode_reg, off["i_sb"]), ("jeq_imm", 2, 0, "cp_nosb"), b.ldx_w(1, 2, off["s_dev"]), "cp_nosb",
            b.stx_dw(10, 1, HB + 40)]


def _copy_ok(off: dict, fds: dict, inode_reg: int, yes: str, tag: str) -> list:
    """¿Dio ya el gate por buena esa copia sellada? Es para el mapeo del cargador. Usa r0-r4 (y HB)."""
    if "copies" not in fds:
        return []
    if not hookmode.inode_storage():
        return [*_copy_key(off, inode_reg), b.ld_map_fd(1, fds["copies"]), b.mov_reg(2, 10), b.add_imm(2, HB + 32),
                b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, f"{tag}_nocopy"),
                b.ldx_dw(1, 0, 0), ("jne_imm", 1, COPY_OK, f"{tag}_nocopy"), b.ldx_dw(1, 0, 8), b.stx_dw(10, 1, HB + 48),
                b.call(b.HELPER_KTIME), b.ldx_dw(1, 10, HB + 48), ("jgt_reg", 1, 0, yes), f"{tag}_nocopy"]
    return [b.ld_map_fd(1, fds["copies"]), b.mov_reg(2, inode_reg), b.mov_imm(3, 0), b.mov_imm(4, 0),
            b.call(HELPER_INODE_STORAGE_GET), ("jeq_imm", 0, 0, f"{tag}_nocopy"),
            b.ldx_dw(1, 0, 0), ("jeq_imm", 1, COPY_OK, yes), f"{tag}_nocopy"]


def _copy_entry(off: dict, fds: dict) -> list:
    """r8 = lo apuntado de la copia cuyo inodo está en r7, y r7 = lo que dice (0 si no hay nada que valga)."""
    if hookmode.inode_storage():
        return [b.ld_map_fd(1, fds["copies"]), b.mov_reg(2, 7), b.mov_reg(3, 10), b.add_imm(3, CV), b.mov_imm(4, 1),
                b.call(HELPER_INODE_STORAGE_GET), ("jeq_imm", 0, 0, "cp_done"),      # sin memoria para apuntarlo
                b.mov_reg(8, 0), b.ldx_dw(7, 8, 0)]
    look = [b.ld_map_fd(1, fds["copies"]), b.mov_reg(2, 10), b.add_imm(2, HB + 32), b.call(b.HELPER_MAP_LOOKUP)]
    return [*_copy_key(off, 7), *look, ("jne_imm", 0, 0, "cp_have"),
            b.st_dw(10, HB + 48, 0), b.st_dw(10, HB + 56, 0), b.ld_map_fd(1, fds["copies"]), b.mov_reg(2, 10),
            b.add_imm(2, HB + 32), b.mov_reg(3, 10), b.add_imm(3, HB + 48), b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE),
            *look, ("jeq_imm", 0, 0, "cp_done"),
            "cp_have", b.mov_reg(8, 0), b.ldx_dw(7, 8, 0),
            # lo que se contestó vale hasta su hora; después, como si no se hubiera preguntado
            ("jeq_imm", 7, COPY_OK, "cp_said"), ("jne_imm", 7, COPY_NO, "cp_entry"),
            "cp_said", b.call(b.HELPER_KTIME), b.ldx_dw(1, 8, 8), ("jgt_reg", 1, 0, "cp_entry"), b.mov_imm(7, 0),
            "cp_entry"]


def copy_verdict(off: dict, fds: dict) -> list:
    """memexec, con la política ya en [P]: la copia sellada que ejecuta un runtime verificado y que el núcleo no reconoció
    (PX_ASK). Si el gate la dio por buena, a «allow»; si no lo era, sigue la política. Si aún no lo ha dicho, se le
    pregunta una vez y la llamada se repite (`repeat_call`): el proceso vuelve a entrar en ella desde el principio, sin que
    haya corrido nada de la copia. Si la parada con la que se repite no se pudiera retirar, el proceso acaba ahí: parado no
    se queda. Como mucho COPY_WAIT_NS, y solo si quien contesta late: pasado eso, la política, y la próxima vez se pregunta
    de nuevo.
    Usa r0-r5, r7, r8, CV, SCRATCH y HB; r9 (la clase) se conserva."""
    from arx.modules import kguard as k
    if "copies" not in fds or any(off.get(x) is None for x in STOP_FIELDS):
        return []
    return [
        b.ldx_dw(1, 10, P), b.and_imm(1, PX_ASK), ("jeq_imm", 1, 0, "cp_done"),
        b.ldx_dw(7, 6, 8 * off["arg"]["memexec"]["bprm"]), ("jeq_imm", 7, 0, "cp_done"),
        b.ldx_dw(7, 7, off["bprm_file"]), ("jeq_imm", 7, 0, "cp_done"),
        b.ldx_dw(7, 7, off["f_inode"]), ("jeq_imm", 7, 0, "cp_done"),
        b.st_dw(10, CV, 0),
        *_copy_entry(off, fds),                                              # r8 = lo apuntado; r7 = lo que dice
        ("jeq_imm", 7, COPY_OK, "allow"), ("jeq_imm", 7, COPY_NO, "cp_done"),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, CV),
        b.st_w(10, k.SCRATCH, 0), b.ld_map_fd(1, fds["copies_beat"]), b.mov_reg(2, 10), b.add_imm(2, k.SCRATCH),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "cp_done"),
        b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, CV), ("jgt_reg", 1, 2, "cp_beats"),
        b.insn(0x1F, 2, 1), ("jgt_imm", 2, COPY_WAIT_NS, "cp_late"),         # nadie va a contestar
        "cp_beats",
        ("jeq_imm", 7, 0, "cp_new"),
        b.ldx_dw(2, 10, CV), b.insn(0x1F, 2, 7), ("jgt_imm", 2, COPY_WAIT_NS, "cp_late"), ("ja", "cp_again"),
        "cp_new",
        b.ldx_dw(1, 10, CV), b.stx_dw(8, 1, 0),
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_dw(10, 0, HB),
        b.ldx_dw(1, 10, _v("O_A")), b.stx_dw(10, 1, HB + 8), b.ldx_dw(1, 10, _v("O_B")), b.stx_dw(10, 1, HB + 16),
        b.ld_map_fd(1, fds["copies_ring"]), b.mov_reg(2, 10), b.add_imm(2, HB), b.mov_imm(3, COPY_ASK),
        b.mov_imm(4, RB_FORCE_WAKEUP), b.call(HELPER_RINGBUF_OUTPUT), ("jne_imm", 0, 0, "cp_late"),
        "cp_again",
        *([*b.for_each(fds["steps"], "cp_step"),
           ("sub", ["cp_step", b.ldx_dw(7, 4, CV), *([b.call(b.HELPER_KTIME)] * (PAUSE_READS * PAUSE_ROUNDS // STEPS)),
                    b.insn(0x1F, 0, 7), b.mov_reg(1, 0), b.mov_imm(0, 1), ("jgt_imm", 1, COPY_PAUSE_NS, "cp_stop"),
                    b.mov_imm(0, 0), "cp_stop", b.exit_()])]
          if "steps" in fds else
          [b.ldx_dw(7, 10, CV), b.mov_imm(8, PAUSE_ROUNDS), "cp_pause",
           *([b.call(b.HELPER_KTIME)] * PAUSE_READS), b.insn(0x1F, 0, 7), ("jgt_imm", 0, COPY_PAUSE_NS, "cp_repeat"),
           b.add_imm(8, -1), ("jne_imm", 8, 0, "cp_pause")]),
        "cp_repeat",
        b.call(HELPER_CURRENT_TASK_BTF), b.mov_reg(8, 0), *repeat_call(off, 8, HB, "cp_done", "cp_stuck", "cp_"),
        "cp_stuck", b.mov_imm(1, SIGKILL), b.call(HELPER_SEND_SIGNAL), ("ja", "cp_done"),
        "cp_late", b.st_dw(8, 0, 0),
        "cp_done",
    ]


def _anon_ok(off: dict, fds: dict, inode_reg: int, yes: str, tag: str) -> list:
    """¿Este inodo ya lo aceptó memexec (sellado: no puede cambiar)? Usa r0-r3."""
    if "anon_ok" not in fds:
        return []
    return [b.stx_dw(10, inode_reg, CK), b.ld_map_fd(1, fds["anon_ok"]), b.mov_reg(2, 10), b.add_imm(2, CK),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, f"{tag}_aok_no"),
            b.ldx_dw(1, 0, 0), b.ldx_dw(2, inode_reg, off["i_ino"]), ("jeq_reg", 1, 2, yes),
            f"{tag}_aok_no"]


def _rootish(cred_reg: int, off: dict, yes: str) -> list:
    """Si alguno de los cuatro uid de la cred (real, efectivo, guardado, de ficheros) es 0, a `yes`. Usa r2."""
    out = []
    for f in ("cred_uid", "cred_euid", "cred_suid", "cred_fsuid"):
        out += [b.ldx_w(2, cred_reg, off[f]), ("jeq_imm", 2, 0, yes)]
    return out


def _credforge(off: dict, fds: dict, ok: str, tag: str) -> list:
    """credforge: la cred OBJETIVA (task->real_cred: override_creds de overlayfs o NFS solo cambia la subjetiva) tiene
    un uid 0 y la identidad legítima de este hilo no. Sin entrada: si el proceso nació antes de la carga, se siembra con
    lo que tiene (TOFU) y no hay veredicto; si nació después, no hay veredicto (un mapa lleno no se convierte en un
    falso positivo). Si es una cred falsificada, sigue con a = (uid << 32 | euid) de ahora y b = el euid legítimo.
    Usa r0-r5, r7, r8."""
    if "credexp" not in fds or "shield_state" not in fds:
        return [("ja", ok)]
    return [
        # revisión de L1 (#1, #2): solo armado. Lo arma KernelCover cuando el seguimiento del exec y el de setuid ya están
        # enganchados (shield_state[0] = el instante de armar); antes, ni veredicto ni siembra
        b.st_w(10, CV, 0), b.ld_map_fd(1, fds["shield_state"]), b.mov_reg(2, 10), b.add_imm(2, CV),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, ok), b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, ok),
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, ok), b.mov_reg(7, 0),
        b.ldx_dw(8, 7, off["real_cred"]), ("jeq_imm", 8, 0, ok),
        *_rootish(8, off, f"{tag}_root"), ("ja", ok),
        f"{tag}_root",
        b.ldx_w(2, 7, off["task_pid"]), b.stx_w(10, 2, CK),
        b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, f"{tag}_have"),
        # sin entrada: ¿nació antes de la carga? (shield_state[0] = el instante de la carga, CLOCK_BOOTTIME)
        b.st_w(10, CV, 0), b.ld_map_fd(1, fds["shield_state"]), b.mov_reg(2, 10), b.add_imm(2, CV),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, ok),
        b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, ok),
        b.ldx_dw(2, 7, off["start_boottime"]), ("jgt_reg", 2, 1, ok),      # nació después: sin veredicto
        b.mov_imm(2, 1), b.ldx_w(3, 8, off["cred_euid"]), _lsh(3, 32), b.insn(0x4F, 2, 3),
        b.stx_dw(10, 2, CV),                                               # {rootish: 1, euid}
        b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.mov_reg(3, 10), b.add_imm(3, CV),
        b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE),                      # BPF_NOEXIST: TOFU, una vez
        ("ja", ok),
        f"{tag}_have",
        b.ldx_w(1, 0, 0), b.and_imm(1, 1), ("jne_imm", 1, 0, ok),          # su identidad legítima ya era root
        b.ldx_w(1, 0, 4), b.stx_dw(10, 1, _v("O_B")),                      # b = el euid legítimo
        b.ldx_w(2, 8, off["cred_euid"]), b.ldx_w(3, 8, off["cred_uid"]), _lsh(3, 32), b.insn(0x4F, 2, 3),
        b.stx_dw(10, 2, _v("O_A")),                                        # a = uid << 32 | euid de ahora
    ]


def _v(name: str) -> int:
    from arx.modules import kguard as k
    return k.V + getattr(k, name)


# ── los filtros (los llama kguard._filter: r6 = ctx; a «allow» si no interesa) ─
def filter_memexec(off: dict, fds: dict, sleepable: bool = False) -> list:
    arg, asks = off["arg"]["memexec"], "copies" in fds and "exempt" in fds
    return [
        *unitpowers.note_given(off, fds),
        *_zero_out(), *_kind(KIND["memexec"]), b.st_dw(10, P, 0),
        b.ldx_dw(7, 6, 8 * arg["bprm"]), ("jeq_imm", 7, 0, "allow"),
        b.ldx_dw(7, 7, off["bprm_file"]), ("jeq_imm", 7, 0, "allow"),          # r7 = el fichero
        b.ldx_dw(8, 7, off["f_inode"]), ("jeq_imm", 8, 0, "allow"),            # r8 = su inodo
        *_anon_check(off, 8, "allow", "mx"),
        b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, _v("O_A")),
        *_runtime_ok(off, fds, 7, 8, "allow", "mx", sleepable, "mx_ask" if asks else None),
        b.mov_imm(9, 0), *([("ja", "mx_rec"), "mx_ask", b.mov_imm(9, PX_ASK), "mx_rec"] if asks else []),
        # b = el proceso padre (revisión de L1, #3): runc crea su copia sellada en el padre (`runc create`) y la
        # ejecuta en el hijo (`runc init`), que muere al fallar; el gate la reconoce por el padre, que sigue vivo
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "mx_np"), b.ldx_dw(2, 0, off["real_parent"]),
        ("jeq_imm", 2, 0, "mx_np"), b.ldx_w(2, 2, off["tgid"]), b.stx_dw(10, 2, _v("O_B")),
        "mx_np",
        # verificación de 5e578fe: y en los 32 bits altos de b, el dispositivo del memfd (a = su inodo): el gate
        # reconoce la copia sellada por los dos, no por el primer memfd del mismo tamaño
        b.ldx_dw(1, 8, off["i_sb"]), ("jeq_imm", 1, 0, "mx_nd"), b.ldx_w(1, 1, off["s_dev"]), _lsh(1, 32),
        b.ldx_dw(2, 10, _v("O_B")), b.insn(0x4F, 2, 1), b.stx_dw(10, 2, _v("O_B")),
        "mx_nd",
        *_name_to_comm2(off, 7, "mx"),
        *_policy(fds, F_FILELESS, C_SERVICE | C_NONADMIN | C_UNPROVEN, "mx"),
        b.ldx_dw(1, 10, P), b.insn(0x4F, 1, 9), b.stx_dw(10, 1, P),
    ]


def _suid_pair(off: dict, fds: dict) -> list:
    """Revisión de L1 (#9): la excepción de suidmap es un PAR aprendido o aceptado (arx accept): este programa set-uid
    con esta biblioteca, por la clave de los dos (inodo, dispositivo y ctime: cualquier retoque la invalida). La clave de
    la biblioteca se deja también en `suid_aux` (por tgid) para que el aviso la lleve y aceptarlo cree el par. r7 =
    fichero, r8 = su inodo. Usa r0-r3."""
    if "suid_ok" not in fds or "suid_aux" not in fds:
        return []
    return [*inode_key(off, 8, PK + 24, "mp_no"),
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, CK),
            b.ld_map_fd(1, fds["suid_aux"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.mov_reg(3, 10),
            b.add_imm(3, PK + 24), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            *exe_key(off, PK, "mp_no"),
            b.ld_map_fd(1, fds["suid_ok"]), b.mov_reg(2, 10), b.add_imm(2, PK), b.call(b.HELPER_MAP_LOOKUP),
            ("jne_imm", 0, 0, "allow"),
            "mp_no"]


def _idmapped(off: dict, file_reg: int, yes: str, tag: str) -> list:
    """Revisión de L1 (#16): si el montaje de ese fichero lleva otro idmap que la raíz de quien llama (un montaje
    idmapped: el dueño que aplica el núcleo no es el i_uid crudo), a `yes`. Sin idmapped mounts (< 5.12), nada. Usa
    r0-r3 y [SC]; `file_reg` debe ser r6-r9."""
    if any(off.get(f) is None for f in ("mnt_idmap", "task_fs", "fs_root", "path_mnt", "f_path")):
        return []
    return [b.ldx_dw(3, file_reg, off["f_path"] + off["path_mnt"]), ("jeq_imm", 3, 0, f"{tag}_ni"),
            b.ldx_dw(3, 3, off["mnt_idmap"]), b.stx_dw(10, 3, SC),
            b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, f"{tag}_ni"),
            b.ldx_dw(1, 0, off["task_fs"]), ("jeq_imm", 1, 0, f"{tag}_ni"),
            b.ldx_dw(1, 1, off["fs_root"] + off["path_mnt"]), ("jeq_imm", 1, 0, f"{tag}_ni"),
            b.ldx_dw(1, 1, off["mnt_idmap"]), b.ldx_dw(2, 10, SC), ("jne_reg", 1, 2, yes),
            f"{tag}_ni"]


def filter_mmapx(off: dict, fds: dict, sleepable: bool = False) -> list:
    arg, powers = off["arg"]["mmapx"], unitpowers.ready(off, fds)
    no_file, named = ("mm_nofile", "mm_pw") if powers else ("allow", "allow")
    return [
        *_zero_out(), b.st_dw(10, _v("O_DEC"), 0), *_kind(KIND["memmap"]), b.st_dw(10, P, 0),
        *hookmode.map_exec(off, 6, 8 * arg["prot"], 8 * arg["file"], "allow"),
        b.ldx_dw(7, 6, 8 * arg["file"]), ("jeq_imm", 7, 0, no_file),
        b.ldx_dw(8, 7, off["f_inode"]), ("jeq_imm", 8, 0, "allow"),
        *unitpowers.stdin_script(off, fds, 8 * arg["file"], "mm_end"),
        # ¿un set-uid de root que corre para otra cuenta? (cred subjetiva: euid 0 y uid real distinto de 0)
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "mm_pv"),
        b.ldx_dw(1, 0, off["task_cred"]), ("jeq_imm", 1, 0, "mm_pv"),
        b.ldx_w(2, 1, off["cred_euid"]), ("jne_imm", 2, 0, "mm_pv"),
        b.ldx_w(2, 1, off["cred_uid"]), ("jeq_imm", 2, 0, "mm_pv"),
        b.stx_dw(10, 2, _v("O_B")),                                          # b = la cuenta para la que corre
        # ¿lo puede escribir alguien que no es root? dueño, permisos, nosuid, FUSE o anónimo; en un montaje idmapped el
        # dueño que aplica el núcleo no es el i_uid crudo (#16): se juzga como escribible
        *_idmapped(off, 7, "mm_suid", "mi"),
        b.ldx_w(2, 8, off["i_uid"]), ("jne_imm", 2, 0, "mm_suid"),
        _ldx_h(2, 8, off["i_mode"]), b.and_imm(2, 0o022), ("jne_imm", 2, 0, "mm_suid"),
        b.ldx_dw(2, 7, off["f_path"] + off["path_mnt"]), ("jeq_imm", 2, 0, "mm_suid"),
        b.ldx_w(2, 2, off["mnt_flags"]), b.and_imm(2, MNT_NOSUID), ("jne_imm", 2, 0, "mm_suid"),
        b.ldx_dw(4, 8, off["i_sb"]), ("jeq_imm", 4, 0, "allow"),
        b.ldx_dw(2, 4, off["s_magic"]), ("jeq32_imm", 2, FUSE_SUPER_MAGIC, "mm_suid"),
        b.ldx_w(2, 8, off["i_nlink"]), ("jeq_imm", 2, 0, "mm_suid"),
        ("ja", "allow"),
        "mm_suid",
        *_kind(KIND["suidmap"]),
        *_suid_pair(off, fds),
        b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, _v("O_A")),
        b.ldx_w(2, 8, off["i_uid"]), _lsh(2, 32), b.ldx_dw(3, 10, _v("O_B")), b.insn(0x4F, 2, 3),
        b.stx_dw(10, 2, _v("O_B")),                                          # b = dueño del fichero << 32 | cuenta
        *_name_to_comm2(off, 7, "ms"),
        *_policy(fds, F_SUIDMAP, C_ALL, "ms"),
        ("ja", "mm_end"),
        # un fichero anónimo proyectado como código PRIVADO (el cargador): ld.so /proc/self/fd/N
        "mm_pv",
        b.ldx_dw(2, 6, 8 * arg["flags"]), b.and_imm(2, MAP_TYPE), ("jne_imm", 2, MAP_PRIVATE, named),
        *_anon_check(off, 8, named, "mm"),
        *_anon_ok(off, fds, 8, "allow", "mm"), *_copy_ok(off, fds, 8, "allow", "mm"),
        b.ldx_dw(4, 8, off["i_sb"]), ("jeq_imm", 4, 0, "allow"),            # (r4 no sobrevive a la consulta)
        b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, _v("O_A")),
        b.ldx_w(2, 4, off["s_dev"]), b.stx_dw(10, 2, _v("O_B")),
        *_runtime_ok(off, fds, 7, 8, "allow", "mm", sleepable),
        *_name_to_comm2(off, 7, "mm"),
        *_policy(fds, F_FILELESS, C_SERVICE | C_NONADMIN | C_UNPROVEN, "mm"),
        *(_mmap_powers(off, fds) if powers else []),
        "mm_end",
    ]


def _mmap_powers(off: dict, fds: dict) -> list:
    """Los poderes de un servicio que pasan por mmap con PROT_EXEC (unitpowers): `execmem`, memoria sin fichero (o de uno sin
    nombre) en un intérprete que no genera código; `libw`, una biblioteca que puede escribir alguien que no es root. Basta con
    su dueño y sus permisos: quien solo puede escribir en su directorio no puede poner ahí más que ficheros suyos."""
    return [("ja", "mm_end"),
            "mm_pw",                                                         # r7 = el fichero, r8 = su inodo
            b.ldx_w(2, 8, off["i_nlink"]), ("jne_imm", 2, 0, "mm_named"),
            b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, _v("O_A")), *_name_to_comm2(off, 7, "mma"),
            "mm_nofile",
            *_kind(KIND["execmem"]),
            *exempt(off, fds, X_INTERP, "mm_xm", "mma"), ("ja", "allow"),
            "mm_xm", *unitpowers.power(off, fds, "execmem", "mpx", "mm_end"),
            "mm_named",
            b.ldx_w(2, 8, off["i_uid"]), ("jne_imm", 2, 0, "mm_lw"),
            _ldx_h(2, 8, off["i_mode"]), b.and_imm(2, 0o022), ("jeq_imm", 2, 0, "allow"),
            "mm_lw",
            *exe_key(off, EK, "allow"),
            b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, _v("O_A")), b.ldx_dw(1, 10, EK), ("jne_reg", 1, 2, "mm_lib"),
            b.ldx_dw(1, 8, off["i_sb"]), ("jeq_imm", 1, 0, "allow"), b.ldx_w(2, 1, off["s_dev"]), b.ldx_w(1, 10, EK + 8),
            ("jeq_reg", 1, 2, "allow"),                                      # el propio ejecutable: eso es ejecutarlo
            "mm_lib", *_name_to_comm2(off, 7, "mml"),
            *unitpowers.power(off, fds, "libw", "mlx", "mm_end")]


def filter_mprot(off: dict, fds: dict, sleepable: bool = False) -> list:
    """file_mprotect(vma, reqprot, prot): memoria que ya existía y pasa a ser código en un intérprete que no lo genera. `prot`
    es el efectivo (con READ_IMPLIES_EXEC ya sumado). Lo proyectado de un fichero con nombre y sin tocar no cuenta (las
    reubicaciones del cargador); lo que ya era código, tampoco."""
    arg = off["arg"]["mprot"]
    if not unitpowers.ready(off, fds):
        return [("ja", "allow")]
    copied = [b.ldx_dw(2, 7, off["vma_anon"]), ("jne_imm", 2, 0, "mp_anon")] if off.get("vma_anon") is not None else []
    return [
        *_zero_out(), *_kind(KIND["execmem"]), b.st_dw(10, P, 0),
        b.ldx_dw(2, 6, 8 * arg["prot"]), b.and_imm(2, PROT_EXEC), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(7, 6, 8 * arg["vma"]), ("jeq_imm", 7, 0, "allow"),
        b.ldx_dw(2, 7, off["vma_flags"]), b.and_imm(2, VM_EXEC), ("jne_imm", 2, 0, "allow"),
        b.ldx_dw(8, 7, off["vma_file"]), ("jeq_imm", 8, 0, "mp_anon"),
        b.ldx_dw(2, 8, off["f_inode"]), ("jeq_imm", 2, 0, "allow"),
        b.ldx_dw(3, 2, off["i_ino"]), b.stx_dw(10, 3, _v("O_A")),
        b.ldx_w(9, 2, off["i_nlink"]), *_name_to_comm2(off, 8, "mpn"), ("jeq_imm", 9, 0, "mp_anon"),
        *copied, ("ja", "allow"),
        "mp_anon",
        *exempt(off, fds, X_INTERP, "mp_xm", "mpa"), ("ja", "allow"),
        "mp_xm", *unitpowers.power(off, fds, "execmem", "mpp", "mp_end"),
        "mp_end",
    ]


def filter_heapx(off: dict, fds: dict, sleepable: bool = False) -> list:
    """security_vm_enough_memory_mm: el montón que crece (brk) no pasa por mmap ni por mprotect, y con READ_IMPLIES_EXEC nace
    como código. Lo primero, si el proceso lleva esa marca: casi ninguno la lleva, y a los demás no se les mira nada más."""
    if not unitpowers.ready(off, fds):
        return [("ja", "allow")]
    return [
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "allow"),
        b.ldx_w(2, 0, off["personality"]), b.and_imm(2, READ_IMPLIES_EXEC), ("jeq_imm", 2, 0, "allow"),
        *_zero_out(), *_kind(KIND["execmem"]), b.st_dw(10, P, 0),
        *exempt(off, fds, X_INTERP, "hx_xm", "hxa"), ("ja", "allow"),
        "hx_xm", *unitpowers.power(off, fds, "execmem", "hxp", "hx_end"),
        "hx_end",
    ]


def filter_memopen(off: dict, fds: dict, sleepable: bool = False) -> list:
    arg = off["arg"]["memopen"]
    script = unitpowers.script(off, fds, 8 * arg["file"], "mo_end") if unitpowers.script_ready(off, fds) else []
    no_swap = "mo_file" if script else "allow"
    return [
        *_zero_out(), *_kind(KIND["credforge"]), b.st_dw(10, P, 0), b.st_dw(10, _v("O_DEC"), 0),
        b.ldx_dw(7, 6, 8 * arg["file"]), ("jeq_imm", 7, 0, "allow"),
        # credforge primero (sale enseguida si la cred no tiene ningún uid 0); sin linaje no hay credforge (revisión de L1,
        # #5: antes quedaba código inalcanzable y memopen no cargaba)
        *([*_credforge(off, fds, "mo_files", "mo"), *_policy(fds, F_CREDFORGE, C_ALL, "mc"), ("ja", "mo_end")]
          if "credexp" in fds and "shield_state" in fds else []),
        "mo_files",
        b.ldx_dw(7, 6, 8 * arg["file"]), ("jeq_imm", 7, 0, "allow"),
        b.ldx_dw(8, 7, off["f_inode"]), ("jeq_imm", 8, 0, "allow"),
        b.ldx_w(9, 7, off["f_mode"]),                                       # r9 = f_mode (la clase aún no está)
        # selfmem: /proc/<pid>/mem (o task/<tid>/mem) para escribir, del propio proceso
        b.mov_reg(2, 9), b.and_imm(2, FMODE_WRITE), ("jeq_imm", 2, 0, "mo_swap"),
        b.ldx_dw(4, 8, off["i_sb"]), ("jeq_imm", 4, 0, "mo_swap"),
        b.ldx_dw(2, 4, off["s_magic"]), ("jne32_imm", 2, PROC_SUPER_MAGIC, "mo_swap"),
        b.mov_reg(3, 7), b.add_imm(3, off["f_path"] + off["path_dentry"]), *_probe(SC, 8, 3),
        ("jne_imm", 0, 0, "mo_swap"), b.ldx_dw(3, 10, SC), ("jeq_imm", 3, 0, "mo_swap"),
        b.add_imm(3, off["d_name"] + off["qstr_name"]), *_probe(SC, 8, 3), ("jne_imm", 0, 0, "mo_swap"),
        b.ldx_dw(3, 10, SC), ("jeq_imm", 3, 0, "mo_swap"), b.st_dw(10, SC, 0), *_probe(SC, 4, 3),
        b.ldx_w(2, 10, SC), ("jne32_imm", 2, 0x006D656D, "mo_swap"),       # "mem\0"
        b.mov_reg(3, 8), b.add_imm(3, off["proc_pid"] - off["proc_vfs"]), *_probe(SC, 8, 3),
        ("jne_imm", 0, 0, "mo_swap"), b.ldx_dw(3, 10, SC), ("jeq_imm", 3, 0, "mo_swap"),
        b.stx_dw(10, 3, HB),                                               # [HB] = el struct pid de esa memoria
        b.add_imm(3, off["pid_numbers"] + off["upid_nr"]), b.st_dw(10, SC, 0), *_probe(SC, 4, 3),
        b.ldx_w(5, 10, SC), b.stx_dw(10, 5, _v("O_A")),                    # a = el pid de esa memoria
        # revisión de L1 (#6): «uno mismo» es la misma memoria, no el mismo número: la tarea de ese pid
        # (pid->tasks[PIDTYPE_PID].first, menos pid_links en task_struct) y su mm frente al de quien abre. Cubre
        # /proc/<pid>/task/<otro hilo>/mem y un hijo con CLONE_VM
        b.ldx_dw(3, 10, HB), b.add_imm(3, off["pid_tasks"]), b.st_dw(10, SC, 0), *_probe(SC, 8, 3),
        ("jne_imm", 0, 0, "mo_swap"), b.ldx_dw(3, 10, SC), ("jeq_imm", 3, 0, "mo_swap"),
        b.add_imm(3, off["mm"] - off["task_pid_links"]), b.st_dw(10, SC, 0), *_probe(SC, 8, 3),
        ("jne_imm", 0, 0, "mo_swap"),
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, "mo_swap"), b.ldx_dw(2, 0, off["mm"]),
        ("jeq_imm", 2, 0, "mo_swap"), b.ldx_dw(3, 10, SC), ("jeq_reg", 2, 3, "mo_self"),
        ("ja", "mo_swap"),
        "mo_self",
        *exempt(off, fds, X_SELFMEM, "allow", "mos"),
        *_kind(KIND["selfmem"]),
        *_policy(fds, F_FILELESS, C_SERVICE | C_NONADMIN | C_UNPROVEN, "mos"),
        ("ja", "mo_end"),
        # swapread: leer un fichero de swap (S_SWAPFILE) o el dispositivo de bloques de un swap
        "mo_swap",
        b.mov_reg(2, 9), b.and_imm(2, FMODE_READ), ("jeq_imm", 2, 0, "allow"),
        b.ldx_w(2, 8, off["i_flags"]), b.and_imm(2, S_SWAPFILE), ("jne_imm", 2, 0, "mo_isswap"),
        *([_ldx_h(2, 8, off["i_mode"]), b.and_imm(2, 0o170000), ("jne_imm", 2, 0o060000, no_swap),
           b.ldx_w(2, 8, off["i_rdev"]), b.stx_w(10, 2, CK),
           b.ld_map_fd(1, fds["swapdevs"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, "allow")] if "swapdevs" in fds else [("ja", no_swap)]),
        "mo_isswap",
        *_kind(KIND["swapread"]),
        b.ldx_w(2, 8, off["i_rdev"]), b.stx_dw(10, 2, _v("O_A")),          # a = el dispositivo (0 si es un fichero)
        b.ldx_dw(2, 8, off["i_ino"]), b.stx_dw(10, 2, _v("O_B")),
        *exempt(off, fds, X_SWAP, "mow_x", "mow"),
        *_policy(fds, F_SWAP, C_NONADMIN, "mow"), *_svc_policy(off, fds, F_SWAP, "mow"), ("ja", "mo_end"),
        "mow_x", *_exempted(fds, F_SWAP, "mowx", "mo_end"),
        *(["mo_file", *script] if script else []),
        "mo_end",
    ]


def filter_credexec(off: dict, fds: dict, sleepable: bool = False) -> list:
    return [*_zero_out(), *_kind(KIND["credforge"]), b.st_dw(10, P, 0),
            *_credforge(off, fds, "allow", "ce"),
            *_policy(fds, F_CREDFORGE, C_ALL, "ce")]


def filter_memdev(off: dict, fds: dict, sleepable: bool = False) -> list:
    """locked_down(what): las razones salen del BTF de este núcleo (su orden cambia entre versiones)."""
    arg = off["arg"]["memdev"]
    lv = off.get("lockdown") or {}
    out = [*_zero_out(), *_kind(KIND["memdev"]), b.st_dw(10, P, 0),
           b.ldx_dw(7, 6, 8 * arg["what"]), _lsh(7, 32), b.rsh_imm(7, 32), b.stx_dw(10, 7, _v("O_A"))]
    deny = {n: lv[n] for n in LOCKDOWN_DENY if n in lv}
    rec = [lv[n] for n in LOCKDOWN_RECORD if n in lv]
    for name, val in deny.items():
        out += [("jeq_imm", 7, val, f"md_{name}")]
    for val in rec:
        out += [("jeq_imm", 7, val, "md_record")]
    locked = {n: lv[n] for n in LOCKDOWN_LOCKED if n in lv} if _lock_ready(off, fds) else {}
    for name, val in locked.items():
        out += [("jeq_imm", 7, val, "md_probes" if name in LOCKDOWN_PROBES else f"md_{name}")]
    end = "md_lock" if _lock_ready(off, fds) else "md_end"      # lo que además pide la ventana, tras la política de siempre
    out += [("ja", "allow")]
    if any(n in locked for n in LOCKDOWN_PROBES):
        out += ["md_probes", *_arx_itself(off, fds, PV, "allow"),
                *_lock(off, fds, "mlk", "md_locked", "md_win", "allow")]
    if "LOCKDOWN_HIBERNATION" in locked:
        # hiberna un servicio (systemd-sleep) por encargo de quien abrió la ventana: vale la de cualquier sesión
        out += ["md_LOCKDOWN_HIBERNATION", *_lock(off, fds, "mlh", "mlh_on", "allow", "allow", whole=True),
                "mlh_on", b.ldx_dw(1, 8, 0), b.and_imm(1, LOCK_HIBERNATES), ("jne_imm", 1, 0, "allow"),
                b.mov_imm(1, C_ALL), b.stx_dw(10, 1, P), ("ja", "md_end")]
    if "LOCKDOWN_KCORE" in deny:
        # B108: el guardián lee /proc/kcore para comprobar el texto del núcleo
        out += ["md_LOCKDOWN_KCORE", *_arx_itself(off, fds, PV, "allow"), *exempt(off, fds, X_KCORE, "mdk_x", "mdk"),
                *_policy(fds, F_MEMDEV, C_SERVICE | C_NONADMIN, "mdk"), ("ja", end),
                "mdk_x", *_exempted(fds, F_MEMDEV, "mdkx", end)]
    if "LOCKDOWN_DEV_MEM" in deny:
        out += ["md_LOCKDOWN_DEV_MEM", *exempt(off, fds, X_DEVMEM, "mdm_x", "mdm"),
                *_policy(fds, F_MEMDEV, C_NONADMIN, "mdm", ((F_DEVMEM_SVC, C_SERVICE),)), ("ja", end),
                "mdm_x", *_exempted(fds, F_MEMDEV, "mdmx", end)]
    if "LOCKDOWN_BPF_READ_KERNEL" in deny:
        out += ["md_LOCKDOWN_BPF_READ_KERNEL", *bpfasks.note_helper(fds, bpfasks.READS, "mdb"), *_arx_itself(off, fds, PV, "allow"),
                *exempt(off, fds, X_BPFREAD, "mdb_x", "mdb"),
                *_policy(fds, F_MEMDEV, C_NONADMIN, "mdb"), *_svc_policy(off, fds, F_MEMDEV, "mdb"),
                ("ja", end),
                "mdb_x", *_exempted(fds, F_MEMDEV, "mdbx", end)]
    if "LOCKDOWN_BPF_WRITE_USER" in deny:
        # sin excepción para nadie: ningún programa de Arx escribe en la memoria de un proceso
        out += ["md_LOCKDOWN_BPF_WRITE_USER", *bpfasks.note_helper(fds, bpfasks.WRITES, "mdw"),
                *_policy(fds, F_MEMDEV, C_SERVICE | C_NONADMIN | C_UNKNOWN, "mdw"), ("ja", end)]
    out += ["md_record", b.st_dw(10, P, 0), ("ja", "md_end")]
    if end == "md_lock":
        out += ["md_lock", *_lock(off, fds, "ml", "md_locked", "md_win", "md_end"),
                "md_win", b.st_dw(10, P, 0), ("ja", "md_end"),        # en su ventana: se deja y se apunta
                "md_locked", b.mov_imm(7, PX_LOCK),
                b.mov_imm(1, 1), b.call(b.HELPER_ANCESTOR_CGROUP), b.ldx_dw(1, 8, 32),
                ("jeq_imm", 1, 0, "ml_nouser"), ("jne_reg", 0, 1, "ml_nouser"), _or_imm(7, PX_USER), "ml_nouser",
                *_unplaced(off, fds),
                b.ldx_dw(1, 10, P), b.insn(0x4F, 1, 7), b.stx_dw(10, 1, P)]
    return [*out, "md_end"]


def _unplaced(off: dict, fds: dict) -> list:
    """Con LOCK_UNITS en el mapa del cerrojo (r8), r7 |= PX_UNIT si quien llama no viene de una unidad conocida; para leer la
    memoria del núcleo, tampoco si su cadena ha ejecutado algo sin comprobar (unitchain). Abrir /proc/kcore o /dev/mem espera
    a que el gate lo decida; a media verificación de un programa BPF (BPF_READ_KERNEL) no se puede: lo hizo ya su carga."""
    from arx.modules import unitchain, unithome
    if "units" not in fds or off.get("group_leader") is None or off.get("start_boottime") is None:
        return []
    lv = off.get("lockdown") or {}
    reads = [lv[n] for n in ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM", "LOCKDOWN_BPF_READ_KERNEL") if n in lv]
    opens = [("jeq_imm", 1, lv[n], "ml_opens") for n in ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM") if n in lv]
    follow = [] if "uprogs" not in fds else [
        b.ldx_dw(1, 10, _v("O_A")), *[("jeq_imm", 1, v, "ml_reads") for v in reads], ("ja", "ml_placed"),
        "ml_reads", *unithome.placed(off, fds, UH, "ml_unit", "ml_stray", "ur", chain=True, wait="ml_wait",
                                     unless=[b.ldx_dw(1, 10, _v("O_A")), *opens, ("ja", "ml_stray"), "ml_opens"]),
        "ml_wait", *kept.refuse(unitchain.wait_exit()[:-1], kept.POWER, kept.WAITS, tag="kw"), "ml_placed"]
    return [b.ldx_dw(1, 8, 0), b.and_imm(1, LOCK_UNITS), ("jeq_imm", 1, 0, "ml_unit"), *follow,
            *unithome.placed(off, fds, UH, "ml_unit", "ml_stray", "uh"),
            "ml_stray", _or_imm(7, PX_UNIT), "ml_unit"]


def _lock_ready(off: dict, fds: dict) -> bool:
    return "lock" in fds and None not in (off.get("loginuid"), off.get("sessionid"))


def _lock(off: dict, fds: dict, tag: str, on: str, window: str, no: str, whole: bool = False) -> list:
    """¿Pide la autoprotección una ventana para esto? A `no` si no está puesta; a `window` si la hay y la abrió la sesión
    de quien llama (`whole`: cualquiera); si no, a `on`, con el valor del mapa en r8. Usa r0-r3, r8, [CK] y [CV]."""
    mine = [("ja", on)] if whole else [
        b.call(HELPER_CURRENT_TASK_BTF), ("jeq_imm", 0, 0, on),
        b.ldx_w(1, 0, off["loginuid"]), b.stx_w(10, 1, CV), b.ldx_w(1, 0, off["sessionid"]), b.stx_w(10, 1, CV + 4),
        b.ldx_dw(1, 10, CV), b.ldx_dw(2, 8, 16), ("jne_reg", 1, 2, on),
        b.call(b.HELPER_KTIME), b.ldx_dw(3, 8, 24), ("jgt_reg", 3, 0, window), ("ja", on)]
    return [b.st_w(10, CK, 0), b.ld_map_fd(1, fds["lock"]), b.mov_reg(2, 10), b.add_imm(2, CK),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, no), b.mov_reg(8, 0),
            b.ldx_dw(1, 8, 0), ("jeq_imm", 1, 0, no),
            *([b.call(b.HELPER_KTIME), b.ldx_dw(3, 8, 8), ("jgt_reg", 3, 0, window)] if whole else []), *mine]


def lock_class(lu_slot: int, cls_reg: int, cls_service: int, cls_unknown: int, cls_unit: int) -> list:
    """Con PX_LOCK en [P], tras saber la clase: a una sesión se le niega, administre o no, con excepción o sin ella; y
    cuenta como sesión lo que nació de un inicio de sesión (loginuid) o corre en user.slice, aunque se haya movido a la
    unidad de un servicio. Lo que systemd arrancó desde una unidad que Arx no conoce (PX_UNIT), igual, con su clase. Un
    servicio, como sin ella. Usa r1-r3."""
    return [b.ldx_dw(1, 10, P), b.and_imm(1, PX_LOCK), ("jeq_imm", 1, 0, "lk_no"),
            ("jne_imm", cls_reg, cls_service, "lk_sess"),
            b.ldx_dw(2, 10, lu_slot), b.mov_imm(3, -1), b.rsh_imm(3, 32), ("jne_reg", 2, 3, "lk_unk"),
            b.ldx_dw(1, 10, P), b.and_imm(1, PX_USER), ("jne_imm", 1, 0, "lk_unk"),
            b.ldx_dw(1, 10, P), b.and_imm(1, PX_UNIT), ("jeq_imm", 1, 0, "lk_no"),
            b.mov_imm(cls_reg, cls_unit), ("ja", "lk_sess"),
            "lk_unk", b.mov_imm(cls_reg, cls_unknown),
            "lk_sess", b.ldx_dw(1, 10, P), b.and_imm(1, ~PX_EXEMPT), _or_imm(1, C_NONADMIN | C_ADMIN | C_UNKNOWN | C_UNIT),
            b.stx_dw(10, 1, P),
            "lk_no"]


def _arx_itself(off: dict, fds: dict, at: int, yes: str) -> list:
    """¿Lo pide Arx? Por su identidad (bpflsm.current_ident: el guardián y el gate comprobados, en el mapa `arxid`), nunca
    por el cgroup en el que corre. Con cargas directas (task_btf): estos programas ya piden la tarea con BTF y siguen sin
    pedir probe_read_kernel. Deja la clave en [r10+at, +16). Usa r0-r3."""
    if "arxid" not in fds:
        return []
    if off.get("group_leader") is None or off.get("start_boottime") is None:
        vitals.swallowed("kshield._arx_itself", LookupError("task_struct.group_leader or start_boottime"))
        return []
    return [*b.current_ident({"group_leader": off["group_leader"], "start": off["start_boottime"]}, at, True),
            *b.is_ident(fds["arxid"], at, yes)]


TRACK_FUNCS = ("bpf_lsm_bprm_committing_creds", "bpf_lsm_task_fix_setuid", "bpf_lsm_socket_listen",
               "bpf_lsm_socket_accept", "bpf_lsm_sk_free_security", "bpf_lsm_inode_unlink", "bpf_lsm_inode_rename",
               "bpf_lsm_bpf_map", "bpf_lsm_path_truncate", "bpf_lsm_file_truncate", "bpf_lsm_file_open",
               "bpf_lsm_mmap_file", "vfs_mkdir", "bpf_lsm_file_permission", "bpf_lsm_inode_link",
               "bpf_lsm_file_mprotect", "do_page_mkwrite", "bpf_lsm_file_ioctl", "bpf_lsm_file_ioctl_compat",
               "bpf_lsm_task_kill", "bpf_lsm_ptrace_access_check")
# lo que cambia los metadatos de un fichero, y el nombre de su rastreador (exe_changed_program): los de ACL, desde 6.2
EXE_CHANGES = {"exe_attr": "bpf_lsm_inode_setattr", "exe_xattr": "bpf_lsm_inode_setxattr",
               "exe_rmxattr": "bpf_lsm_inode_removexattr", "exe_acl": "bpf_lsm_inode_set_acl",
               "exe_rmacl": "bpf_lsm_inode_remove_acl"}
EXE_CHANGES_NEW = ("exe_acl", "exe_rmacl")          # antes, una ACL entra por setxattr
FILTERS = {"memexec": filter_memexec, "mmapx": filter_mmapx, "memopen": filter_memopen,
           "credexec": filter_credexec, "memdev": filter_memdev, "mprot": filter_mprot, "heapx": filter_heapx,
           "sockfam": rareasks.filter_sockfam, "autoload": rareasks.filter_autoload,
           "bpfprog": bpfasks.filter_bpfprog, proctrace.HOOK: proctrace.filter_tracex}
# Estos dos pueden cargarse dormibles (bpf_ima_file_hash solo existe ahí): primero así y, si el núcleo no puede, sin él
SLEEPABLE = ("memexec", "mmapx")


def setuid_track(off: dict, fds: dict) -> list:
    """Para el programa de setuid de kguard, en su salida «allow» (lo que se deja pasar): la identidad legítima de este
    hilo pasa a la nueva cred (credforge). Revisión de L1 (#15): un setuid que este gancho deja pasar aún puede fallar
    después (set_cred_ucounts, otro LSM detrás); con el rastreador de commit_creds cargado (`pending`), aquí solo se
    deja PENDIENTE con la dirección de la cred nueva y pasa a credexp cuando esa misma cred se aplica. r6 = ctx. Usa
    r0-r4."""
    if "credexp" not in fds or any(off.get(f) is None for f in ("task_pid", "cred_euid")):
        return []
    arg = off["arg"]["setuid"]
    pending = "pending" in fds
    out = [b.ldx_dw(4, 6, 8 * arg["new"]), ("jeq_imm", 4, 0, "trk_end"),
           b.mov_imm(3, 0), *[x for f in ("cred_uid", "cred_euid", "cred_suid", "cred_fsuid")
                              for x in (b.ldx_w(2, 4, off[f]), ("jeq_imm", 2, 0, "trk_root"))],
           ("ja", "trk_val"), "trk_root", b.mov_imm(3, 1),
           "trk_val", b.ldx_w(2, 4, off["cred_euid"]), _lsh(2, 32), b.insn(0x4F, 3, 2)]
    if pending:
        out += [b.stx_dw(10, 4, PV), b.stx_dw(10, 3, PV + 8)]
    else:
        out += [b.stx_dw(10, 3, CV)]
    out += [b.call(b.HELPER_PID_TGID), _lsh(0, 32), b.rsh_imm(0, 32), b.stx_w(10, 0, CK),
            b.ld_map_fd(1, fds["pending" if pending else "credexp"]), b.mov_reg(2, 10), b.add_imm(2, CK),
            b.mov_reg(3, 10), b.add_imm(3, PV if pending else CV),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            "trk_end"]
    return out


def track_commit_program(fds: dict) -> bytes:
    """Revisión de L1 (#15), fentry de commit_creds(new): si este hilo tiene una identidad pendiente de un setuid y la cred
    que se aplica es ESA (la misma dirección), pasa a credexp. Un setuid que falló después del gancho no llega aquí con
    su cred; un commit_creds(prepare_kernel_cred(0)) de un exploit trae otra dirección y no se legitima."""
    return b.assemble([
        b.mov_reg(6, 1), b.ldx_dw(7, 6, 0),
        b.call(b.HELPER_PID_TGID), _lsh(0, 32), b.rsh_imm(0, 32), b.stx_w(10, 0, -4),
        b.ld_map_fd(1, fds["pending"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"),
        b.ldx_dw(1, 0, 0), ("jne_reg", 1, 7, "out"),
        b.ldx_dw(1, 0, 8), b.stx_dw(10, 1, -16),
        b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.mov_reg(3, 10), b.add_imm(3, -16),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        b.ld_map_fd(1, fds["pending"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(3),
        "out", b.mov_imm(0, 0), b.exit_()])


# ── programas que solo llevan cuentas (LSM sin registro) ─────────────────────
def track_exec_program(off: dict, fds: dict) -> bytes:
    """bprm_committing_creds(bprm): la cred que el exec va a aplicar. Bajar es legítimo siempre; subir a root solo con
    un set-uid de root (el núcleo ya no lo eleva en un montaje nosuid ni con no_new_privs). Lo demás no se legitima
    (credforge lo verá en la siguiente comprobación). Con binfmt_misc y la marca «C» (qemu-user para binarios de otra
    arquitectura), la cred sale del binario original (bprm->executable, bprm_creds_from_file con execfd_creds) y no del
    intérprete: vale el set-uid de cualquiera de los dos."""
    exe = off.get("bprm_executable")
    return b.assemble([
        b.mov_reg(6, 1), b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "out"),
        b.ldx_dw(8, 7, off["bprm_cred"]), ("jeq_imm", 8, 0, "out"),
        b.call(b.HELPER_PID_TGID), _lsh(0, 32), b.rsh_imm(0, 32), b.stx_w(10, 0, CK),
        b.ldx_w(2, 8, off["cred_euid"]), _lsh(2, 32), b.stx_dw(10, 2, CV),       # {0, euid}
        *_rootish(8, off, "up"),
        ("ja", "store"),
        "up",
        b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "grant"),                                            # sin entrada: la siembra el exec
        b.ldx_w(1, 0, 0), b.and_imm(1, 1), ("jne_imm", 1, 0, "grant"),          # ya era root
        b.ldx_dw(2, 7, off["bprm_file"]), ("jeq_imm", 2, 0, "try_exe"),
        b.ldx_dw(2, 2, off["f_inode"]), ("jeq_imm", 2, 0, "try_exe"),
        _ldx_h(3, 2, off["i_mode"]), b.and_imm(3, S_ISUID), ("jeq_imm", 3, 0, "try_exe"),
        b.ldx_w(3, 2, off["i_uid"]), ("jeq_imm", 3, 0, "grant"),
        # revisión de L1 (#16): en un montaje idmapped el núcleo eleva por el dueño traducido, no por el crudo: el
        # set-uid que el núcleo aplicó vale
        b.ldx_dw(9, 7, off["bprm_file"]), ("jeq_imm", 9, 0, "try_exe"), *_idmapped(off, 9, "grant", "ti"),
        "try_exe",
        *([b.ldx_dw(2, 7, exe), ("jeq_imm", 2, 0, "out"),
           b.ldx_dw(2, 2, off["f_inode"]), ("jeq_imm", 2, 0, "out"),
           _ldx_h(3, 2, off["i_mode"]), b.and_imm(3, S_ISUID), ("jeq_imm", 3, 0, "out"),
           b.ldx_w(3, 2, off["i_uid"]), ("jeq_imm", 3, 0, "grant"),
           b.ldx_dw(9, 7, exe), *_idmapped(off, 9, "grant", "te")] if exe is not None else []),
        ("ja", "out"),
        "grant",
        b.ldx_dw(2, 10, CV), _or_imm(2, 1), b.stx_dw(10, 2, CV),
        "store",
        b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.mov_reg(3, 10), b.add_imm(3, CV),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "out", b.mov_imm(0, 0), b.exit_()])


def track_setuid_program(off: dict, fds: dict) -> bytes:
    """task_fix_setuid sin el programa de kguard (kernel.guard: off): solo lleva la cuenta (nada se niega aquí)."""
    off = {**off, "arg": {**off.get("arg", {}), "setuid": (off.get("arg") or {}).get("setuid") or {"new": 0, "old": 1}}}
    return b.assemble([b.mov_reg(6, 1), *setuid_track(off, fds), b.mov_imm(0, 0), b.exit_()])


def agent_mark_program(off: dict, fds: dict) -> bytes:
    """socket_listen(sock, …) / socket_accept(sock, …): si quien escucha o acepta es un agente de claves verificado (por
    el inodo de su ejecutable, bit X_AGENT), ese socket es un agente (mapa `agents`: el struct sock). kguard lo mira
    al conectar, además del nombre."""
    return b.assemble([
        b.mov_reg(6, 1), b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "out"),
        b.ldx_dw(7, 7, off["sock_sk"]), ("jeq_imm", 7, 0, "out"),
        *exempt(off, fds, X_AGENT, "mark", "am"), ("ja", "out"),
        "mark",
        b.stx_dw(10, 7, CK), b.call(b.HELPER_UID_GID), _lsh(0, 32), b.rsh_imm(0, 32), b.stx_dw(10, 0, CV),
        b.ld_map_fd(1, fds["agents"]), b.mov_reg(2, 10), b.add_imm(2, CK), b.mov_reg(3, 10), b.add_imm(3, CV),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "out", b.mov_imm(0, 0), b.exit_()])


# ── revisión de L1 (punto 5c): árboles valiosos (opcional) ───────────────────
DCACHE_DISCONNECTED = 0x20         # dentry->d_flags: un dentry suelto (open_by_handle_at, NFS), sin camino a la raíz
VALUABLE_HOOKS = {"vt_unlink": ("bpf_lsm_inode_unlink", "dentry", 1), "vt_rename": ("bpf_lsm_inode_rename", "rename", 1),
                  "vt_truncate": ("bpf_lsm_path_truncate", "path", 0),
                  "vt_ftruncate": ("bpf_lsm_file_truncate", "file", 0),
                  "vt_open": ("bpf_lsm_file_open", "open", 0),
                  "vt_perm": ("bpf_lsm_file_permission", "perm", 0),
                  "vt_mmap": ("bpf_lsm_mmap_file", "mmap", 0),
                  "vt_mprotect": ("bpf_lsm_file_mprotect", "mprotect", 0),
                  "vt_ioctl": ("bpf_lsm_file_ioctl", "ioctl", 0),
                  "vt_ioctl32": ("bpf_lsm_file_ioctl_compat", "ioctl", 0),
                  "vt_link": ("bpf_lsm_inode_link", "link", 0)}


def valuable_hooks() -> dict:
    """VALUABLE_HOOKS y, en «fmodret», el otro sentido de un intercambio de nombres: el núcleo llama al gancho dos veces
    en un RENAME_EXCHANGE, y a la función una sola."""
    if hookmode.mode() != hookmode.FMODRET:
        return VALUABLE_HOOKS
    return {**VALUABLE_HOOKS, "vt_swap": ("bpf_lsm_inode_rename", "rename", 3)}


VM_SHARED = 0x8
# f_mode: un fichero de respaldo (struct backing_file: overlayfs desde 6.6, y EL9). Su bit cambió entre versiones
# (1 << 25 hasta 6.11, 1 << 24 desde 6.12, y las versiones con lo de una y otra): se miran los dos, y lo leído de
# backing_file solo vale si es coherente (ver _vt_mapped_dentry).
FMODE_BACKING_ANY = (1 << 25) | (1 << 24)
# ioctl que cambian el contenido de un fichero sin pasar por file_permission, o borran un subvolumen entero:
# (dirección | tipo | número, sin el tamaño). Sobre el propio fichero: como escribirlo. Los que intercambian o mueven
# bloques entre dos ficheros (uno de ellos en sus argumentos): uno por llamada en un sistema de ficheros con árbol.
# Borrar un subvolumen en un sistema de ficheros con árbol: como una carpeta que sale (puede ir por id, desde cualquier
# carpeta).
IOC_MASK = 0xC000FFFF
IOC_ON_FILE = (0x00006611,            # EXT4_IOC_SWAP_BOOT
               0x4000F514,            # F2FS_IOC_SEC_TRIM_FILE
               0x4000580A, 0x4000580B, 0x40005824, 0x40005825)   # XFS_IOC_ALLOCSP, FREESP y sus 64
IOC_ON_FS = (0xC000660F,              # EXT4_IOC_MOVE_EXT
             0xC000586D,              # XFS_IOC_SWAPEXT
             0x40005881, 0x40005883,  # XFS_IOC_EXCHANGE_RANGE, XFS_IOC_COMMIT_RANGE
             0xC000F509)              # F2FS_IOC_MOVE_RANGE
IOC_BTRFS_DESTROY, IOC_BTRFS_DESTROY_V2 = 0x4000940F, 0x4000943F   # BTRFS_IOC_SNAP_DESTROY y _V2
IOC_BCH_DESTROY = 0x4000BC11          # BCH_IOCTL_SUBVOLUME_DESTROY
IOC_SUBVOL = (IOC_BTRFS_DESTROY, IOC_BTRFS_DESTROY_V2, IOC_BCH_DESTROY)
BTRFS_SUBVOL_SPEC_BY_ID = 1 << 4      # btrfs_ioctl_vol_args_v2.flags (en el byte 16): el subvolumen, por su id
BTRFS_SUPER_MAGIC = 0x9123683E
BTRFS_FIRST_FREE_OBJECTID = 256       # el inodo de la raíz de todo subvolumen de btrfs
WHO_SWAP = 0xFFFFFFFE                 # la cuenta de los intercambios de bloques del disco (aparte de las de la gente)
HELPER_PROBE_READ_USER = 112
VT_IOCF = -504                        # 1: lo que se cuenta es un intercambio de bloques (su cuenta, WHO_SWAP)
VT_VPTR, VT_SUB = -344, -336          # (al buscar la raíz: el valor hallado y el subvolumen leído; antes de contar)
VT_DEPTH = 24                     # niveles de directorio que se suben buscando la raíz de un árbol
VT_TREES_MAX = 32
VT_RECENT_S = 600                 # lo creado en los últimos 10 min no cuenta (temporales, lo que se está creando)
VT_CREATED_MAX = 65536            # los ficheros creados en un árbol que se recuerdan (LRU: el que sale, cuenta)
VT_CREATE_QUOTA = 4096            # los que cada cuenta apunta por árbol en VT_RECENT_S (más, no se apuntan)
VT_WRITTEN_MAX = 16384            # los ficheros de un árbol ya contados en esta ventana por escribirlos
VT_OUT_MAX = 16384                # los ficheros vistos fuera de todo árbol (por inodo y directorio), aparte
MAY_WRITE = 0x2
FMODE_CREATED = 0x100000          # f_mode: el open que creó el fichero
O_TMPFILE_BIT = 0o20000000        # f_flags: __O_TMPFILE (un fichero sin nombre, recién creado; FMODE_CREATED no va)
FMODE_WRITE = 0x2
VT_WK = -104                      # la clave de vwritten: [-104, -88) (16 bytes)
VT_SRC_TREE, VT_DIROUT = -72, -80  # el árbol de un directorio que se mueve; 1: negar, 2: con permiso
VT_WIN = -128                     # (loginuid, sesión) de quien llama: [-128, -120)
VT_DV = -144                      # un valor de vdir: [-144, -128) (16 bytes)
VT_WINDOWS_MAX = 16
VT_ANC_MAX = 256                  # las carpetas de encima de los árboles (moverlas es sacar el árbol)
VT_SUB_MANY = 0xFFFFFFFF          # vtrees/vanc: esa clave es de carpetas de varios subvolúmenes (ver vtsub/vansub)
VT_MOVED = 3                      # vstate[3]: cuántas veces entró en un árbol, movido, algo que puede tener proyecciones vivas
OVERLAYFS_SUPER_MAGIC = 0x794C7630
BPF_NOEXIST = 1                   # map_update: solo si no estaba (lo marcado como de antes no vuelve a ser nuevo)
BPF_EXIST = 2                     # map_update: solo si sigue estando
VT_OK = -176                      # la clave de vout: [-176, -152) (24 bytes)
VT_QK, VT_QV = -184, -200         # la clave y un valor nuevo de vcquota
VT_DK = -224                      # la clave de vdir: [-224, -208) (uid << 32 | árbol, loginuid, 0)
VT_WHO = -232                     # cuenta: lo leído de las credenciales de quien escribe
PF_KTHREAD = 0x00200000           # task->flags: un hilo del núcleo
WHO_KTHREAD = 0x80000000          # la cuenta (fsuid) que presenta un hilo del núcleo, aparte de la local
VT_SK = -240                      # la clave de vstop (tgid, árbol)
VT_BUD = -280                     # el presupuesto que vale para este árbol
VT_WINF = -288                    # 1: quien escribe tiene la ventana de una cuenta (no se frena)
VT_UK, VT_UV = -304, -312         # la clave de vwinused (16 bytes: loginuid, sesión, árbol, 0) y un valor nuevo
VT_TK = -316                      # la clave de vtotal (el árbol)
VT_CV = -352                      # un valor nuevo de vcount: [-352, -320) (inicio, cuenta, la ventana anterior)
VT_ACTORS_MAX = 4096              # los presupuestos aprendidos (por cuenta y árbol)
VT_STOP_MAX = 1024                # los procesos detenidos que se recuerdan (por proceso y árbol)
VT_LIVE_MAX = 262144              # ktrees-map: las proyecciones vivas que se siguen (hash sin prealojar, sin echar)
VT_HOSTUID_MAX = 65536
VT_CTR_MAX = 65536                # contenedores con hueco (vctr); el hueco, estable mientras viva algo suyo
LIVE_ROUND_S = 0.25               # la pasada de /proc: trabajo de cada vuelta; la siguiente sigue donde quedó
LIVE_ROUND_PIDS = 512             # y procesos de cada vuelta, como mucho
LIVE_FULL_S = 900.0               # la pasada entera de /proc, aunque nada la pida (lo normal: la pide un suceso, _live_due)
LIVE_PW_TTL_S = 600.0             # lo que dijo NSS de un uid (getpwall, getpwuid), recordado
LIVE_PW_NEG_TTL_S = 60.0          # que un uid no es de nadie, menos: una cuenta recién creada no espera 10 min
PASSWD = "/etc/passwd"            # si cambia, lo recordado de NSS se olvida
VT_LT0 = -312                     # cuándo empezó el recorrido (_vt_live_again)
LIVE_AGAIN_X = 8                  # cada no contando de verdad deja a deber 8 veces lo que tardó en contarse
LIVE_AGAIN_FREE_NS = 10 ** 9      # y con más de esto a deber, no se recuenta (quien suelta algo y reintenta, sí)
LIVE_LEARN_S = 300.0              # la pasada entera mientras algún árbol aprende lo vivo (de ella salen sus muestras)
LIVE_MAPS_MAX = 16 << 20          # de cada maps, lo compartido con escritura que se guarda; más, y cuenta como sin leer
LIVE_RELISTS = 3                  # al acabar la lista, los procesos nuevos: se vuelve a mirar como mucho estas veces
LIVE_TABLES = 64                  # tablas de montaje de otros espacios guardadas a la vez, y carpetas situadas
LIVE_PLACES = 65536
VT_ID_CTR = 1 << 62               # la identidad estable de un contenedor (no su hueco), para lo aprendido
LIVE_READ_S = 2.0                 # lo que se espera a que /proc/PID/maps conteste (toma el mmap_lock del proceso)
LIVE_READERS_STUCK = 4            # lectores de maps atrapados a la vez; más, y lo demás se salta (y se cuenta)
LIVE_SEEN_LINES = 4096            # lo último que se le vio a cada proceso en los árboles (cuenta si luego no contesta)
VT_LIVE_CNT_MAX = 16384           # sus cuentas, por (cuenta, árbol) y por árbol (las de su reserva común)
VT_POOL = 0xFFFFFFFD              # la «cuenta» de la reserva común de un árbol: las cuentas sin presupuesto aprendido
VT_LK, VT_LV = -408, -384         # la clave de vlive [-408, -384) (cuenta|árbol, ino, generación) y su valor (16)
VT_LCK, VT_LPK = -368, -360       # las claves de vlivecnt: cuenta|árbol y reserva|árbol
VT_LCTX = -352                    # el contexto del recorrido: [-352, -320) (objetivo, árbol, vivas suyas, de la reserva)
VT_NS, VT_NSI = -248, -256       # el espacio de usuarios que se sube y la vuelta (_vt_userns_owner)
VT_LG, VT_LCTX_EVICT = -264, -320 # lo que le es suyo a la cuenta (VT_LIVE_G o 0) y [VT_LCTX + 32]: borrar a la marcada
VT_LIVE_G = 128                   # las proyecciones vivas que una cuenta sin presupuesto aprendido tiene por suyas
VT_WHO_CTR = 0xC0000000           # la «cuenta» de un contenedor conocido (su hueco en vctr), para lo vivo
VT_LF_TOP, VT_LF_OVER = 1, 2      # vliveflag: la que más lleva de la reserva; lo sembrado le sobraba
# 1: un fichero ya contado en esta ventana que se proyecta: solo su proyección viva. Comparte sitio con VT_BIRTH, que es
# solo de la parada (kind mkwrite, sin lo vivo): la pila de quien llama al recorrido y la suya (32) suman 512 como mucho
VT_LONLY = -448
HELPER_PID_TGID, HELPER_COMM, HELPER_SEND_SIGNAL, HELPER_ANCESTOR_CGROUP = 14, 16, 109, 123
PTRACE_MODE_ATTACH = 0x02
NSEC_PER_TICK = 10_000_000         # USER_HZ es 100 en Linux: el comienzo de /proc/<pid>/stat, en ticks
VT_CG_LEVEL = 2                   # el cgroup que cuenta: el de su servicio o contenedor (system.slice/x.service)
VT_CG_SHARE = 10                  # se detiene si su cgroup lleva al menos 1/10 de lo gastado por la cuenta
VT_SV = -408                      # un valor nuevo de vstop: [-408, -352) (56 bytes)
VT_GK, VT_GV = -424, -440         # la clave de vcgc (cgroup, cuenta << 32 | árbol) y un valor nuevo
VT_BIRTH, VT_TMP, VT_NOW, VT_UNTIL = -448, -456, -464, -472
VT_TGK = -476                     # la clave de vstopped (el tgid)
VT_HV = -496                      # su valor: [-496, -480) (nacimiento, hasta)
VT_STOP_VALUE = 56                # vstop: cuenta << 32 | árbol, veces, comm[16], nacimiento, hasta, señal
VT_DIR_ALERTS_MAX = 6             # avisos distintos de carpetas negadas por cuenta, árbol y hora (más, se agrupan)
DIR_REFUSED, DIR_MOVED = 0, 8     # los dos contadores de vdir
S_IFMT, S_IFDIR, S_IFREG = 0o170000, 0o040000, 0o100000
PROT_WRITE, MAP_SHARED = 0x2, 0x1
VALUABLE_DEFAULTS = {"budget": 200, "window_s": 60, "snapshots": False}
VT_BUDGET_MAX = 1_000_000
JUMP_FACTOR = 4                   # (vbudget.JUMP)
# verificación de 5e578fe: un árbol valioso es de datos; el sistema no (paquetes, registros, cachés: lo borran y lo
# renombran sus dueños a todas horas)
VT_SYSTEM = ("/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/run", "/sbin",
             "/sys", "/tmp", "/usr", "/var", "/var/cache", "/var/lib", "/var/log", "/var/tmp", "/var/spool",
             "/var/lib/dpkg", "/var/lib/rpm", "/var/lib/apt", "/var/lib/dnf", "/var/lib/docker",
             "/var/lib/containerd", "/snap", "/opt")
VT_SYSTEM_UNDER = ("/proc/", "/sys/", "/dev/", "/run/", "/boot/", "/usr/", "/etc/", "/bin/", "/sbin/", "/lib/",
                   "/lib64/", "/var/lib/dpkg/", "/var/lib/rpm/", "/var/cache/", "/var/log/", "/tmp/", "/var/tmp/")
PKG_TOOLS = ("dpkg", "apt", "apt-get", "aptitude", "unattended-upgrade", "rpm", "dnf", "dnf5", "yum", "microdnf",
             "zypper", "pacman", "apk", "packagekitd")


def valuable_tree_ok(path: str) -> bool:
    return path not in VT_SYSTEM and not path.startswith(VT_SYSTEM_UNDER)


def valuable_settings(cfg: dict | None) -> dict:
    """`kernel.valuable` en config.json: {"trees": [rutas, o {"path": ruta, "budget": n}], "budget": ficheros borrados,
    renombrados, truncados o escritos por cuenta y árbol en la ventana (el de los árboles sin uno propio), "window_s": la
    ventana, "snapshots": instantáneas btrfs/ZFS cada hora y al frenar}. Sin árboles, nada."""
    v = ((cfg or {}).get("kernel") or {}).get("valuable") or {}
    given, own = [], {}
    for t in v.get("trees") or []:   # una ruta, o {"path": ruta, "budget": n} con su propio presupuesto
        path = t.get("path") if isinstance(t, dict) else t
        if isinstance(path, str) and path.startswith("/") and len(given) < VT_TREES_MAX:
            given.append(path)
            if isinstance(t, dict) and t.get("budget") is not None:
                try:
                    own[path] = max(10, min(VT_BUDGET_MAX, int(t["budget"])))
                except (TypeError, ValueError):
                    pass
    # el nombre que se dio y el real (un enlace no cuela un directorio del sistema)
    real = {t: os.path.realpath(t) if valuable_tree_ok(os.path.normpath(t)) else os.path.normpath(t) for t in given}
    trees = list(real.values())
    try:
        budget = max(10, min(VT_BUDGET_MAX, int(v.get("budget", VALUABLE_DEFAULTS["budget"]))))
        window = max(5, min(3600, int(v.get("window_s", VALUABLE_DEFAULTS["window_s"]))))
    except (TypeError, ValueError):
        budget, window = VALUABLE_DEFAULTS["budget"], VALUABLE_DEFAULTS["window_s"]
    budgets = {real[t]: n for t, n in own.items() if valuable_tree_ok(real[t])}
    return {"trees": [t for t in trees if valuable_tree_ok(t)], "budget": budget, "window_s": window,
            "budgets": budgets, "names": {real[t]: t for t in given},
            "snapshots": bool(v.get("snapshots", False)),
            "refused": [t for t in trees if not valuable_tree_ok(t)]}


def _vt_walk(off: dict, fds: dict, p: str, hit: str, miss: str) -> list:
    """r7 = un dentry: se sube por d_parent hasta VT_DEPTH niveles buscando la raíz de un árbol valioso por (inodo,
    dispositivo); salta a `hit` con r0 = su valor en vtrees, o a `miss`. Usa [r10-24..-9]."""
    out = []
    for i in range(VT_DEPTH):
        out += [b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, f"{p}up{i}"),
                b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -24),
                b.ldx_dw(2, 1, off["i_sb"]), ("jeq_imm", 2, 0, f"{p}up{i}"), b.ldx_w(2, 2, off["s_dev"]),
                b.stx_dw(10, 2, -16),
                b.ld_map_fd(1, fds["vtrees"]), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
                *(_vt_subvol(off, hit, f"{p}up{i}", f"{p}s{i}", fds.get("vtsub")) if _vt_subvol_ready(off) else
                  [("jne_imm", 0, 0, hit)]),
                f"{p}up{i}", b.ldx_dw(2, 7, off["d_parent"]), ("jeq_imm", 2, 0, miss),
                ("jeq_reg", 2, 7, f"{p}root" if _vt_loose(off, fds) else miss),
                b.mov_reg(7, 2)]
    out += [("ja", f"{p}deep" if _vt_loose(off, fds) else miss)]
    if _vt_loose(off, fds):
        # la raíz de lo que se subió: un dentry suelto (DCACHE_DISCONNECTED) de un sistema de ficheros que tiene un
        # árbol valioso cuenta como de ese árbol (no se sabe dónde está)
        out += [f"{p}root", b.ldx_w(2, 7, off["d_flags"]), b.and_imm(2, off["dcache_disconnected"]),
                ("jeq_imm", 2, 0, miss),
                # (y agotados los VT_DEPTH niveles sin llegar a nada: en un sistema de ficheros con árbol, cuenta)
                f"{p}deep", b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, miss), b.ldx_dw(2, 1, off["i_sb"]),
                ("jeq_imm", 2, 0, miss), b.ldx_w(2, 2, off["s_dev"]), b.stx_w(10, 2, -16),
                b.ld_map_fd(1, fds["vsb"]), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, hit), ("ja", miss)]
    return out


def _vt_subvol_ready(off: dict) -> bool:
    return all(off.get(k) is not None for k in ("btrfs_vfs_inode", "btrfs_root", "btrfs_anon_dev"))


def _vt_subvol(off: dict, yes: str, no: str, tag: str, sub_fd: int | None = None) -> list:
    """r0 = lo hallado en vtrees o vanc (o 0), r7 = el dentry, la clave (ino, s_dev) en [r10-24]: a `yes` si ese valor no
    pide subvolumen ([r0+4] = 0) o si el inodo es de ese subvolumen de btrfs (btrfs_inode.root->anon_dev: en btrfs los
    inodos se numeran por subvolumen, la raíz de todo subvolumen es el 256 y el superbloque es uno para todo el disco);
    si no, a `no`. Si esa clave es de varias carpetas de subvolúmenes distintos ([r0+4] = VT_SUB_MANY: una instantánea
    montada encima, dos árboles que son subvolúmenes), la de este subvolumen está en `sub_fd` con la clave (ino, s_dev |
    subvolumen << 32). r0 = el valor de la carpeta hallada al saltar a `yes`; usa r1-r3, r7 no."""
    many = [] if sub_fd is None else [
        ("jne32_imm", 2, VT_SUB_MANY - (1 << 32), f"{tag}_no"), b.stx_w(10, 1, -12),
        b.ld_map_fd(1, sub_fd), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP), b.st_w(10, -12, 0),
        ("jne_imm", 0, 0, yes)]
    return [("jeq_imm", 0, 0, no), b.ldx_w(2, 0, 4), ("jeq_imm", 2, 0, yes), b.stx_dw(10, 0, VT_VPTR),
            b.ldx_dw(3, 7, off["d_inode"]), ("jeq_imm", 3, 0, no),
            b.add_imm(3, off["btrfs_root"] - off["btrfs_vfs_inode"]), b.st_dw(10, VT_SUB, 0), *_probe(VT_SUB, 8, 3),
            b.ldx_dw(3, 10, VT_SUB), ("jeq_imm", 3, 0, f"{tag}_no"), b.add_imm(3, off["btrfs_anon_dev"]),
            b.st_dw(10, VT_SUB, 0), *_probe(VT_SUB, 4, 3),
            b.ldx_dw(0, 10, VT_VPTR), b.ldx_w(1, 10, VT_SUB), b.ldx_w(2, 0, 4), ("jeq_reg", 1, 2, yes), *many,
            f"{tag}_no", ("ja", no)]


def _btrfs_devs(mountinfo: str | None = None) -> set:
    """Los s_dev (MKDEV del núcleo) de los btrfs montados, de mountinfo."""
    if mountinfo is None:
        try:
            with open("/proc/self/mountinfo", encoding="utf-8", errors="replace", newline="\n") as f:
                mountinfo = f.read()
        except OSError:
            return set()
    out = set()
    for line in mountinfo.split("\n"):
        left, sep, right = line.partition(" - ")
        parts, rest = left.split(), right.split()
        if sep and len(parts) > 2 and rest and rest[0] == "btrfs" and ":" in parts[2]:
            try:
                ma, mi = (int(x) for x in parts[2].split(":"))
            except ValueError:
                continue
            out.add((ma << 20) | mi)
    return out


def pod_levels(root: str = "/sys/fs/cgroup") -> dict:
    """{id de cgroup: nivel}: los cgroups de nivel 2 que agrupan pods de Kubernetes (las clases de QoS, con el driver de
    systemd o con cgroupfs): lo que cuenta en ellos es el pod (nivel 3), no la clase entera. Lo pide el gate para el
    núcleo: desde la raíz abierta del árbol (selfprotect._cg_stat)."""
    from arx.modules import selfprotect
    out = {}
    for rel in ("kubepods.slice/kubepods-burstable.slice", "kubepods.slice/kubepods-besteffort.slice",
                "kubepods/burstable", "kubepods/besteffort"):
        try:
            out[selfprotect._cg_stat(os.path.join(root, rel), ns=False).st_ino] = 3
        except OSError:
            continue
    return out


def deep_levels(root: str = "/sys/fs/cgroup") -> dict:
    """{id de cgroup de nivel 2: nivel}: los que agrupan servicios o pods, para que cuente el de debajo. Un servicio dentro
    de un slice de nivel 2 (las instancias de una plantilla, system.slice/system-x.slice/x@1.service, o Slice=: como lo
    reconoce el gate, unitpath) y los pods de Kubernetes (pod_levels)."""
    from arx.modules import selfprotect, unitpath
    out = {}
    for path, _unit in unitpath.running(root, (3,)):
        try:
            out[selfprotect._cg_stat(os.path.join(root, path.rsplit("/", 1)[0]), ns=False).st_ino] = 3
        except OSError:
            continue
    out.update(pod_levels(root))
    return out


NS_GET_PARENT, NS_GET_OWNER_UID = 0xB702, 0xB704


def _host_uids() -> set:
    """Los uid que existen en el host (passwd, y lo de NSS que se pueda enumerar)."""
    import pwd
    try:
        return {p.pw_uid for p in pwd.getpwall()}
    except OSError:
        return set()


def _uid_resolves(uid: int) -> bool:
    """¿NSS da una cuenta para ese uid? Con sssd o LDAP sin enumerar (lo normal), getpwall no la da y getpwuid sí."""
    import pwd
    try:
        pwd.getpwuid(int(uid))
        return True
    except (KeyError, OverflowError, ValueError, OSError):
        return False


def _ns_ino(proc: str, pid, kind: str = "user") -> int | None:
    try:
        return os.stat(f"{proc}/{pid}/ns/{kind}").st_ino
    except OSError:
        return None


def _userns_owner(proc: str, pid, uid: int, init_ns: int | None) -> int:
    """La cuenta de un proceso para lo vivo, como en el núcleo (_vt_userns_owner): si su espacio de usuarios no es el
    inicial, el dueño del de nivel 1 (subiendo con NS_GET_PARENT), salvo que sea root; si no, su uid."""
    import fcntl
    if init_ns is None or _ns_ino(proc, pid) in (None, init_ns):
        return uid
    try:
        fd = os.open(f"{proc}/{pid}/ns/user", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return uid
    try:
        for _ in range(33):
            try:
                pfd = fcntl.ioctl(fd, NS_GET_PARENT)
            except OSError:
                break
            if os.fstat(pfd).st_ino == init_ns:
                os.close(pfd)
                break
            os.close(fd)
            fd = pfd
        owner = struct.unpack("<I", fcntl.ioctl(fd, NS_GET_OWNER_UID, bytes(4)))[0]
        return owner if owner else uid
    except OSError:
        return uid
    finally:
        os.close(fd)


def _started(proc: str, pid) -> int | None:
    """El arranque de un proceso (campo 22 de /proc/PID/stat, que no toma su mmap_lock): el mismo pid, otro proceso."""
    try:
        with open(f"{proc}/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            return int(f.read(4096).rpartition(")")[2].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _mtime_ns(path: str) -> int | None:
    try:
        return os.stat(path).st_mtime_ns
    except OSError:
        return None


def _live_shared(ln: str) -> list | None:
    """Los campos de una línea de /proc/PID/maps, si es de un fichero proyectado compartido y con escritura."""
    if "s " not in ln[:80]:
        return None
    parts = ln.rstrip("\n").split(None, 5)
    return parts if (len(parts) == 6 and len(parts[1]) >= 4 and parts[1][1] == "w" and parts[1][3] == "s"
                     and parts[4] != "0" and parts[5].startswith("/")) else None


def _live_lines(text: str) -> list:
    """De un /proc/PID/maps, lo compartido y con escritura de ficheros: sus campos. También lo que acaba en
    « (deleted)»: lo escribe el núcleo tras un fichero borrado, y también puede ser el nombre de uno (_live_hit)."""
    return [parts for ln in text.split("\n") if (parts := _live_shared(ln)) is not None]


def _read_shared(path: str, limit: int) -> tuple[str, bool, bool]:
    """(las líneas de ese maps que valen, hasta `limit`; si tenía alguna; si se cortó)."""
    out, size, some = [], 0, False
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for ln in f:
            some = True
            if _live_shared(ln) is None:
                continue
            size += len(ln)
            if size > limit:
                return "".join(out), True, True
            out.append(ln)
    return "".join(out), some, False


def _read_maps(path: str, limit: int) -> tuple[str, bool]:
    """Un /proc/PID/maps: (lo que vale, si se cortó). Si no tiene nada (el hilo principal acabó y los demás siguen: la
    memoria ya no cuelga de él), el de otro hilo suyo."""
    text, some, cut = _read_shared(path, limit)
    base, _sep, _name = path.rpartition("/")
    if some:
        return text, cut
    try:
        tids = [t for t in os.listdir(f"{base}/task") if t.isdigit() and t != os.path.basename(base)]
    except OSError:
        return text, cut
    for t in tids:
        try:
            text, some, cut = _read_shared(f"{base}/task/{t}/maps", limit)
        except OSError:
            continue
        if some:
            return text, cut
    return "", False


def _mount_table(text: str, base: str = "") -> dict:
    """{punto de montaje: [((mayor, menor), su raíz dentro del sistema de ficheros, tipo), …]} de un mountinfo, en su
    orden (el último, encima). `base`: la raíz del proceso si no es la de su espacio (sus puntos se dan desde ella)."""
    from arx.modules import fusefence
    out: dict = {}
    for ln in text.split("\n"):
        left, sep, right = ln.partition(" - ")
        f = left.split(" ")
        if not sep or len(f) < 5 or not right:
            continue
        major, _c, minor = f[2].partition(":")
        if not (major.isdigit() and minor.isdigit()):
            continue
        point = fusefence._unescape(f[4])
        if base:
            point = (base.rstrip("/") + point).rstrip("/") or "/"
        out.setdefault(point, []).append(((int(major), int(minor)), fusefence._unescape(f[3]), right.split(" ")[0]))
    return out


def _fs_place(path: str, table: dict, dev: tuple | None) -> tuple | None:
    """(dispositivo, ruta dentro del sistema de ficheros, tipo) de una carpeta, según los montajes de `table`: el más
    largo que la contiene, y de los puestos en el mismo punto el de encima, que sea de `dev` (el que da maps: uno
    montado después encima no engaña). En overlay y btrfs decide el montaje (maps puede dar el de abajo). `dev` None:
    el que esté. None si no hay ninguno."""
    point, rest = path.rstrip("/") or "/", ""
    while True:
        for mdev, root, kind in reversed(table.get(point, ())):
            if dev is None or mdev == dev or kind in ("overlay", "btrfs"):
                return mdev, (root.rstrip("/") + rest) or "/", kind
        if point == "/":
            return None
        head, _sep, name = point.rpartition("/")
        point, rest = head or "/", "/" + name + rest


def _maps_dev(field: str) -> tuple | None:
    major, _c, minor = field.partition(":")
    try:
        return int(major, 16), int(minor, 16)
    except ValueError:
        return None


def _read_mounts(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return f.read(64 << 20)
    except OSError:
        return None


def _ns_rooted(proc: str, pid, ns: int) -> tuple[str, str]:
    """(proceso, su raíz) de cuyo mountinfo sale la tabla del espacio de montajes `ns`: uno que tenga por raíz la del
    espacio (él o un antepasado suyo allí), que los ve todos; si no, él, con la raíz que tenga."""
    p, first = str(pid), None
    for _ in range(32):
        try:
            base = os.readlink(f"{proc}/{p}/root")
        except OSError:
            break
        if base == "/":
            return p, ""
        first = first or (p, base)
        try:
            with open(f"{proc}/{p}/status", encoding="utf-8", errors="replace", newline="\n") as f:
                p = next(ln.split()[1] for ln in f.read(8192).split("\n") if ln.startswith("PPid:"))
        except (OSError, StopIteration, IndexError):
            break
        if p == "0" or _ns_ino(proc, p, "mnt") != ns:
            break
    return first or (str(pid), "")


def _live_doubles(items) -> list:
    """De unas claves de vlive, las que están sin generación (0) y también con ella: el mismo fichero de la misma cuenta."""
    known = {k[:16] for k in items if k[16:20] != bytes(4)}
    return [k for k, v in items.items() if k[16:20] == bytes(4) and k[:16] in known and v[:8] == bytes(8)]


class _LiveClosed(Exception):
    """El freno se cerró mientras la pasada trabajaba: sus descriptores ya no son suyos."""


class _MapsReader:
    """/proc/PID/maps, leído en un hilo aparte con plazo (LIVE_READ_S). Leerlo toma el mmap_lock del proceso, y su
    dueño, sin privilegios, puede retenerlo: un fallo de página sobre un FUSE que su demonio no contesta, con un munmap
    esperando en otro hilo, deja a cualquier lector esperando. Un lector que no contesta se abandona (vuelve solo cuando
    el núcleo lo suelta, y entonces acaba) y su proceso se salta hasta entonces; con LIVE_READERS_STUCK atrapados, lo
    demás también. Así arx-vlive nunca se queda parado."""

    def __init__(self):
        self.q = None
        self.stuck: dict[str, threading.Thread] = {}   # pid → su lector atrapado
        self.cut: set[str] = set()                     # de quién se leyó solo hasta el tope

    @staticmethod
    def _serve(q) -> None:
        while (job := q.get()) is not None:
            path, limit, box = job
            try:
                box["text"], box["cut"] = _read_maps(path, limit)
            except OSError:
                box["text"] = None
            except Exception as _err:  # noqa: BLE001 - el lector no se cae: lo que falle es «no se pudo leer»
                from arx.modules import vitals
                vitals.swallowed("kshield._MapsReader._serve", _err)
                box["text"] = None
            box["done"].set()

    def read(self, path: str, pid: str, limit: int):
        """Lo compartido con escritura de ese maps, None si no se pudo leer (el proceso acabó) o False si no contestó a
        tiempo (se salta). Si pasaba de `limit`, queda en `cut`."""
        import queue
        self.cut.discard(pid)
        self.stuck = {p: t for p, t in self.stuck.items() if t.is_alive()}
        if pid in self.stuck or len(self.stuck) >= LIVE_READERS_STUCK:
            return False
        if self.q is None:
            self.q = queue.SimpleQueue()
            self.t = threading.Thread(target=self._serve, args=(self.q,), name="arx-vlive-maps", daemon=True)
            self.t.start()
        box = {"done": threading.Event()}
        self.q.put((path, limit, box))
        if box["done"].wait(LIVE_READ_S):
            if box.get("cut"):
                self.cut.add(pid)
            return box.get("text")
        self.q.put(None)             # cuando el núcleo lo suelte, acaba
        self.stuck[pid], self.q = self.t, None
        return False


def _container_cgroup(proc: str, pid) -> tuple[int, int] | None:
    """(el id del cgroup, la identidad estable) del contenedor de un proceso, si es de uno que el gate conoce
    (containers.identify). La identidad sale de su nombre: la misma mientras exista, y nunca la de otro."""
    from arx.modules import containers
    try:
        with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
            raw = f.read(65536)
    except OSError:
        return None
    box = containers.identify(raw)
    cg = b.cgroup_id(box["cgroup"]) if box and box.get("cgroup") else None
    return (cg, _container_identity(box)) if cg is not None else None


def _container_identity(box: dict) -> int:
    name = "\0".join(str(box.get(k) or "") for k in ("runtime", "id", "cgroup"))
    return int.from_bytes(hashlib.sha256(name.encode("utf-8", "surrogateescape")).digest()[:8], "big") \
        & (VT_ID_CTR - 1) | VT_ID_CTR


FS_IOC_GETVERSION = 0x80087601


def _generation(path: str, ino: int | None = None):
    """i_generation de un fichero (FS_IOC_GETVERSION); None si su sistema de ficheros no la da, y False si no se puede
    abrir o ya no es el de ese inodo. La ruta la pone quien lo proyectó: se abre sin esperar al demonio de un FUSE que
    no sea de fiar (fusefence.safe_open)."""
    import fcntl

    from arx.modules import fusefence
    fd = fusefence.safe_open(path, os.O_RDONLY | getattr(os, "O_NOATIME", 0) | getattr(os, "O_CLOEXEC", 0))
    if fd is None and getattr(os, "O_NOATIME", 0):
        fd = fusefence.safe_open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    if fd is None:
        return False
    try:
        if ino is not None and os.fstat(fd).st_ino != ino:
            return False
        return struct.unpack("<q", fcntl.ioctl(fd, FS_IOC_GETVERSION, bytes(8)))[0] & 0xFFFFFFFF
    except OSError:
        return None
    finally:
        os.close(fd)


def live_supported(btf_path: str = "/sys/kernel/btf/vmlinux") -> bool:
    """¿Sabe este núcleo bpf_for_each_map_elem (5.13+)? Sin él, las proyecciones cuentan solo por ventana."""
    try:
        return "BPF_FUNC_for_each_map_elem" in enum_values(b.kernel_btf(btf_path), "bpf_func_id")
    except (OSError, ValueError):
        return False


def subvol_dev(path: str, st=None) -> int:
    """El dispositivo del subvolumen de btrfs de esa carpeta (MKDEV del núcleo: lo que da stat), o 0 si no es btrfs."""
    try:
        m = _mount_of(os.path.realpath(path))
        if not m or m[1] != "btrfs":
            return 0
        st = st or os.stat(path)
        return (os.major(st.st_dev) << 20) | os.minor(st.st_dev)
    except OSError:
        return 0


def btrfs_offsets(vmlinux: "b.BTF | bytes | None" = None, module_path: str = "/sys/kernel/btf/btrfs") -> dict:
    """De btrfs_inode y btrfs_root, lo que hace falta para saber el subvolumen de un inodo: del BTF del núcleo si btrfs
    va dentro, o del BTF de su módulo (dividido: sus nombres y tipos siguen a los del núcleo)."""
    out = {"btrfs_vfs_inode": None, "btrfs_root": None, "btrfs_anon_dev": None}
    try:
        base = b.kernel_btf() if vmlinux is None else b.BTF(vmlinux) if isinstance(vmlinux, bytes) else vmlinux
        btfs = [base]
        if base.find(b.BTF.KIND_STRUCT, "btrfs_inode") is None:
            with open(module_path, "rb") as f:
                btfs = [b.BTF(f.read(), str_base=len(base.strs), type_base=len(base.types), base_strs=base.strs)]
        for btf in btfs:
            out = {"btrfs_vfs_inode": btf.member("btrfs_inode", "vfs_inode"),
                   "btrfs_root": btf.member("btrfs_inode", "root"),
                   "btrfs_anon_dev": btf.member("btrfs_root", "anon_dev")}
    except (OSError, ValueError):
        pass
    return out


def _mounted_sb_devs(mountinfo: str | None = None) -> set | None:
    """Los s_dev (mayor << 20 | menor) de lo montado, de mountinfo; None si no se puede leer."""
    if mountinfo is None:
        try:
            with open("/proc/self/mountinfo", encoding="utf-8", errors="replace", newline="\n") as f:
                mountinfo = f.read()
        except OSError:
            return None
    out = set()
    for line in mountinfo.split("\n"):
        parts = line.split()
        if len(parts) > 2 and ":" in parts[2]:
            try:
                ma, mi = (int(x) for x in parts[2].split(":"))
            except ValueError:
                continue
            out.add((ma << 20) | mi)
    return out


def _vt_loose(off: dict, fds: dict) -> bool:
    return off.get("d_flags") is not None and off.get("dcache_disconnected") and fds.get("vsb") is not None


def _vt_fresh(off: dict, fds: dict, yes: str, no: str, p: str) -> list:
    """r7 = un dentry: a `yes` si su inodo, o el de alguno de los directorios de encima, está en vcreated desde hace
    menos de VT_RECENT_S (lo que pasó del cupo dentro de algo recién creado tampoco cuenta: un desempaquetado grande);
    si no, a `no`. r7 sigue igual; usa r9 y [r10-48..-33]."""
    out = [b.mov_reg(9, 7)]
    for i in range(VT_DEPTH + 1):
        out += [b.ldx_dw(1, 9, off["d_inode"]), ("jeq_imm", 1, 0, f"{p}n{i}"),
                *_vt_recent(off, fds, yes, f"{p}n{i}"),
                # la raíz de un árbol corta la herencia: lo de encima no lo hace reciente
                f"{p}n{i}", b.ldx_dw(1, 9, off["d_inode"]), ("jeq_imm", 1, 0, f"{p}m{i}"),
                b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -24), b.ldx_dw(2, 1, off["i_sb"]),
                ("jeq_imm", 2, 0, f"{p}m{i}"), b.ldx_w(2, 2, off["s_dev"]), b.stx_dw(10, 2, -16),
                b.ld_map_fd(1, fds["vtrees"]), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, no),
                f"{p}m{i}", b.ldx_dw(2, 9, off["d_parent"]), ("jeq_imm", 2, 0, no), ("jeq_reg", 2, 9, no),
                b.mov_reg(9, 2)]
    return out + [("ja", no)]


def _vt_created_key(off: dict, miss: str) -> list:
    """r1 = un inodo: su clave en vcreated, {i_ino, s_dev, i_generation}, en [r10-48..-33]; sin superbloque, a `miss`."""
    return [b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -48),
            b.ldx_w(2, 1, off["i_generation"]), b.stx_w(10, 2, -36),
            b.ldx_dw(2, 1, off["i_sb"]), ("jeq_imm", 2, 0, miss), b.ldx_w(2, 2, off["s_dev"]), b.stx_w(10, 2, -40)]


def _vt_candidate(off: dict, fds: dict, kind: str, arg: int, p: str, miss: str) -> list:
    """r6 = ctx. El dentry del argumento `arg` en r7; si es un fichero con datos que no se creó en los últimos
    VT_RECENT_S (vcreated, lo apunta vt_create) y está dentro de un árbol valioso, salta a «hit» con r0 = el valor del
    árbol en vtrees; si no, a `miss`. `p`: prefijo de etiquetas."""
    out = [b.ldx_dw(7, 6, 8 * arg), ("jeq_imm", 7, 0, miss)]
    if kind == "path":
        out += [b.ldx_dw(7, 7, off["path_dentry"]), ("jeq_imm", 7, 0, miss)]
    elif kind == "file":
        out += [b.ldx_dw(7, 7, off["f_path"] + off["path_dentry"]), ("jeq_imm", 7, 0, miss)]
    # solo lo destructivo de verdad: un fichero con datos (un O_TRUNC de uno vacío no cuenta) y que no se creó hace
    # poco (temporales, lo que se está creando y se renombra). Escribirlo o cambiarle las fechas no lo hace nuevo; lo
    # que no está en vcreated (o salió de él) cuenta
    out += [b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, miss),
            b.ldx_dw(2, 1, off["i_size"]), ("jeq_imm", 2, 0, miss)]
    if off.get("i_generation") is not None and fds.get("vcreated") is not None:
        out += [*_vt_fresh(off, fds, miss, f"{p}old", f"{p}f"),
                # otra carga de d_inode: para el verificador (6.17+, 6.12.119+), otro puntero que puede ser nulo
                f"{p}old", b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, miss), *_vt_created_key(off, miss)]
        if kind in ("path", "file") and fds.get("vwritten") is not None:
            out += [*_vt_counted(fds, miss, f"{p}nc"), f"{p}nc"]   # truncar lo ya contado al escribirlo: no otra vez
    return out + _vt_walk(off, fds, p, "hit", miss)


def _vt_counted(fds: dict, yes: str, no: str) -> list:
    """La clave de vcreated ([r10-48..-33]) también en VT_WK; a `yes` si vwritten la tiene de esta ventana."""
    return [b.ldx_dw(2, 10, -48), b.stx_dw(10, 2, VT_WK), b.ldx_dw(2, 10, -40), b.stx_dw(10, 2, VT_WK + 8),
            b.ld_map_fd(1, fds["vwritten"]), b.mov_reg(2, 10), b.add_imm(2, VT_WK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, no), b.ldx_dw(8, 0, 0),
            b.st_w(10, -4, 2), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, no), b.ldx_dw(9, 0, 0),
            b.call(b.HELPER_KTIME), b.insn(0x1F, 0, 8), ("jgt_reg", 9, 0, yes), ("ja", no)]


def _vt_who(off: dict, tag: str) -> list:
    """r0 = la cuenta que escribe << 32: el uid; o, en un hilo del núcleo con uid 0 (PF_KTHREAD: nfsd escribe así con el
    fsuid de cada cliente), su fsuid con WHO_KTHREAD, aparte de la cuenta local del mismo número. Usa r1-r3 y
    [VT_WHO]."""
    out = [b.call(b.HELPER_UID_GID), _lsh(0, 32)]
    if any(off.get(k) is None for k in ("task_cred", "cred_fsuid", "task_flags")):
        return out
    return out + [("jne_imm", 0, 0, f"{tag}_who"),
                  b.call(HELPER_CURRENT_TASK), b.mov_reg(2, 0), b.add_imm(2, off["task_flags"]),
                  b.st_dw(10, VT_WHO, 0), *_probe(VT_WHO, 4, 2),
                  b.ldx_w(1, 10, VT_WHO), b.and_imm(1, PF_KTHREAD), b.mov_imm(0, 0), ("jeq_imm", 1, 0, f"{tag}_who"),
                  b.call(HELPER_CURRENT_TASK), b.mov_reg(2, 0), b.add_imm(2, off["task_cred"]),
                  b.st_dw(10, VT_WHO, 0), *_probe(VT_WHO, 8, 2),
                  b.ldx_dw(2, 10, VT_WHO), b.mov_imm(0, 0), ("jeq_imm", 2, 0, f"{tag}_who"),
                  b.add_imm(2, off["cred_fsuid"]), b.st_dw(10, VT_WHO, 0), *_probe(VT_WHO, 4, 2),
                  b.ldx_w(0, 10, VT_WHO), b.insn(0x44, 0, 0, 0, WHO_KTHREAD - (1 << 32)), _lsh(0, 32),
                  f"{tag}_who"]


def _vt_userns_ready(off: dict) -> bool:
    return all(off.get(k) is not None for k in ("task_cred", "cred_user_ns", "ns_parent", "ns_level", "ns_owner"))


def _vt_userns_owner(off: dict, tag: str) -> list:
    """r0 = uid << 32 de quien escribe (lo trae), solo para lo vivo: si es de un espacio de usuarios, la de su dueño (el owner del espacio de nivel 1,
    el que cuelga del inicial), salvo que ese dueño sea root (userns-remap: cada uid, la suya). Así muchos uid de un
    espacio no son muchas cuentas. Sube como mucho 32 niveles (el máximo del núcleo). Usa r0-r3 y la pila: [VT_SK] el uid,
    [VT_NS] el espacio, [VT_NSI] la vuelta."""
    def probe(field, size):   # [VT_WHO] = *(r2 + field)
        return [b.mov_reg(3, 2), b.add_imm(3, off[field]), b.st_dw(10, VT_WHO, 0), *_probe(VT_WHO, size, 3)]
    return [b.stx_dw(10, 0, VT_SK),
            b.call(HELPER_CURRENT_TASK), b.mov_reg(2, 0), *probe("task_cred", 8), b.ldx_dw(2, 10, VT_WHO),
            ("jeq_imm", 2, 0, f"{tag}_nsk"), *probe("cred_user_ns", 8), b.ldx_dw(2, 10, VT_WHO),
            ("jeq_imm", 2, 0, f"{tag}_nsk"), b.stx_dw(10, 2, VT_NS), b.st_dw(10, VT_NSI, 0),
            f"{tag}_nsl", b.ldx_dw(2, 10, VT_NS), *probe("ns_level", 4),
            b.ldx_w(2, 10, VT_WHO), ("jeq_imm", 2, 0, f"{tag}_nsk"), ("jeq_imm", 2, 1, f"{tag}_nso"),
            b.ldx_dw(2, 10, VT_NS), *probe("ns_parent", 8), b.ldx_dw(2, 10, VT_WHO), ("jeq_imm", 2, 0, f"{tag}_nsk"),
            b.stx_dw(10, 2, VT_NS), b.ldx_dw(2, 10, VT_NSI), b.add_imm(2, 1), b.stx_dw(10, 2, VT_NSI),
            ("jgt_imm", 2, 32, f"{tag}_nsk"), ("ja", f"{tag}_nsl"),
            f"{tag}_nso", b.ldx_dw(2, 10, VT_NS), *probe("ns_owner", 4), b.ldx_w(0, 10, VT_WHO),
            ("jeq_imm", 0, 0, f"{tag}_nsk"), _lsh(0, 32), ("ja", f"{tag}_nsz"),
            f"{tag}_nsk", b.ldx_dw(0, 10, VT_SK), f"{tag}_nsz"]


def _ctr_name(who) -> str:
    """El principio de la identidad estable de un contenedor (_ctr_identity), para decirlo."""
    return f"{int(who) & (VT_ID_CTR - 1):016x}"[:12]


def account_label(uid) -> str:
    """El nombre de una cuenta del freno: la local, o la que un servidor de ficheros del núcleo presenta (WHO_KTHREAD)."""
    try:
        n = int(uid)
    except (TypeError, ValueError):
        return str(uid)
    if n >= VT_ID_CTR:
        return tr("a container ({id})", id=_ctr_name(n))
    if n & VT_WHO_CTR == VT_WHO_CTR and n not in (WHO_SWAP, VT_POOL):
        return tr("a container")
    if n & WHO_KTHREAD:
        return tr("{uid} through a kernel file server", uid=n & ~WHO_KTHREAD)
    try:
        import pwd
        return pwd.getpwuid(n).pw_name
    except (KeyError, ImportError, OverflowError):
        return str(n)


def _vt_record_created(off: dict, fds: dict, dirs: bool = False) -> list:
    """r7 = el dentry de un fichero que este open acaba de crear (FMODE_CREATED), r1 su inodo: si está dentro de un
    árbol valioso, se apunta en vcreated con la hora de creación (CLOCK_MONOTONIC). Escribirlo, reabrirlo o cambiarle
    las fechas no cambia la entrada. Acaba en «allow»."""
    out = [*_vt_created_key(off, "allow"),
           *_vt_walk(off, fds, "c", "rec", "allow"),
           "rec"]
    if fds.get("vcquota") is not None:   # cada cuenta apunta como mucho VT_CREATE_QUOTA por árbol en VT_RECENT_S
        # (los directorios, con su propio cupo: un desempaquetado que llega tras otro sigue teniendo los suyos, y lo
        # de dentro de ellos es reciente por su directorio)
        out += [b.ldx_w(8, 0, 0), *([b.insn(0x44, 8, 0, 0, -0x80000000)] if dirs else []),   # (or de 32 bits)
                *_vt_who(off, "q"), b.insn(0x4F, 0, 8), b.stx_dw(10, 0, VT_QK),
                b.call(b.HELPER_KTIME), b.mov_reg(9, 0),
                b.ld_map_fd(1, fds["vcquota"]), b.mov_reg(2, 10), b.add_imm(2, VT_QK), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "qnew"), b.mov_reg(7, 0),
                b.mov_reg(2, 9), b.ldx_dw(3, 7, 0), b.insn(0x1F, 2, 3), b.insn(0x37, 2, 0, 0, 1_000_000_000),
                ("jgt_imm", 2, VT_RECENT_S, "qnew"),
                b.ldx_dw(2, 7, 8), ("jgt_imm", 2, VT_CREATE_QUOTA - 1, "allow"),
                b.mov_imm(1, 1), b.atomic_add_dw(7, 1, 8), ("ja", "qok"),
                "qnew", b.stx_dw(10, 9, VT_QV), b.st_dw(10, VT_QV + 8, 1),
                b.ld_map_fd(1, fds["vcquota"]), b.mov_reg(2, 10), b.add_imm(2, VT_QK), b.mov_reg(3, 10),
                b.add_imm(3, VT_QV), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
                "qok"]
    return out + [b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -56),
                  b.ld_map_fd(1, fds["vcreated"]), b.mov_reg(2, 10), b.add_imm(2, -48), b.mov_reg(3, 10),
                  b.add_imm(3, -56), b.mov_imm(4, BPF_NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("ja", "allow")]


def _vt_backing_ready(off: dict, fds: dict) -> bool:
    return all(off.get(k) is not None for k in ("bf_user_path", "backing_file_tid", "kf_rdonly_cast", "f_mode",
                                                 "path_mnt", "vfs_sb", "d_sb")) \
        and fds.get("vsb") is not None


def _vt_mapped_dentry(off: dict, fds: dict) -> list:
    """r1 = el fichero de una proyección: r7 = su dentry. Si es un fichero de respaldo (FMODE_BACKING: overlayfs pone
    en la proyección el de su capa) y la ruta que ve quien lo abrió (backing_file.user_path, leída con
    bpf_rdonly_cast) es coherente (el superbloque de su montaje, el de su dentry y el de su inodo, el mismo; un fichero
    regular) y está en un sistema de ficheros con árbol (vsb), la de esa ruta. Usa r0-r5 y r9."""
    out = [b.ldx_dw(7, 1, off["f_path"] + off["path_dentry"])]
    if not _vt_backing_ready(off, fds):
        return out
    return out + [
        b.ldx_w(2, 1, off["f_mode"]), b.and_imm(2, FMODE_BACKING_ANY), ("jeq_imm", 2, 0, "bk_done"),
        b.mov_imm(2, off["backing_file_tid"]), b.insn(0x85, 0, 2, 0, off["kf_rdonly_cast"]),   # (kfunc)
        ("jeq_imm", 0, 0, "bk_done"),
        b.ldx_dw(9, 0, off["bf_user_path"] + off["path_dentry"]), ("jeq_imm", 9, 0, "bk_done"),
        b.ldx_dw(3, 0, off["bf_user_path"] + off["path_mnt"]), ("jeq_imm", 3, 0, "bk_done"),
        b.ldx_dw(3, 3, off["vfs_sb"]), ("jeq_imm", 3, 0, "bk_done"),
        b.ldx_dw(4, 9, off["d_sb"]), ("jne_reg", 3, 4, "bk_done"),
        b.ldx_dw(2, 9, off["d_inode"]), ("jeq_imm", 2, 0, "bk_done"),
        _ldx_h(5, 2, off["i_mode"]), b.and_imm(5, S_IFMT), ("jne_imm", 5, S_IFREG, "bk_done"),
        b.ldx_dw(2, 2, off["i_sb"]), ("jne_reg", 2, 4, "bk_done"), b.ldx_w(2, 2, off["s_dev"]), b.stx_w(10, 2, -16),
        b.ld_map_fd(1, fds["vsb"]), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "bk_done"), b.mov_reg(7, 9),
        "bk_done"]


def _vt_write_candidate(off: dict, fds: dict, dentry_in_r7: bool = False, live: bool = False) -> list:
    """r1 = un fichero en el que se escribe (file_permission con MAY_WRITE, o proyectado compartido con escritura): si
    es un fichero regular con datos, no creado en los últimos VT_RECENT_S y dentro de un árbol valioso, a «hit»
    (cuenta), una vez por fichero y ventana (vwritten, solo lo contado). Lo visto fuera de todo árbol va a vout, por
    inodo y directorio y con la misma ventana: la próxima escritura sale con esa sola búsqueda. Si no, a «allow».
    Con `dentry_in_r7`, el dentry ya está en r7. Con `live` (una proyección: mmap, mprotect), r1 es el fichero y lo ya
    contado en esta ventana sigue a «hit» con [VT_LONLY] = 1 (no cuenta otra vez, pero es una proyección viva)."""
    return [
        *([b.st_dw(10, VT_LONLY, 0)] if live else []),
        *([] if dentry_in_r7 else [b.ldx_dw(7, 1, off["f_path"] + off["path_dentry"])]), ("jeq_imm", 7, 0, "allow"),
        b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "allow"),
        _ldx_h(2, 1, off["i_mode"]), b.and_imm(2, S_IFMT), ("jne_imm", 2, S_IFREG, "allow"),
        b.ldx_dw(2, 1, off["i_size"]), ("jeq_imm", 2, 0, "allow"),
        *_vt_created_key(off, "allow"),
        *([b.ldx_dw(2, 10, -48), b.stx_dw(10, 2, VT_LK + 8), b.ldx_w(2, 10, -36), b.stx_w(10, 2, VT_LK + 16)]
          if live else []),
        b.ldx_dw(2, 10, -48), b.stx_dw(10, 2, VT_OK), b.ldx_dw(2, 10, -40), b.stx_dw(10, 2, VT_OK + 8),
        b.ldx_dw(2, 7, off["d_parent"]), ("jeq_imm", 2, 0, "allow"), b.ldx_dw(2, 2, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"), b.ldx_dw(2, 2, off["i_ino"]), b.stx_dw(10, 2, VT_OK + 16),
        b.ld_map_fd(1, fds["vout"]), b.mov_reg(2, 10), b.add_imm(2, VT_OK), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "wseen"), b.ldx_dw(8, 0, 0),                           # r8 = cuándo se vio fuera
        b.st_w(10, -4, 2), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "wseen"), b.ldx_dw(9, 0, 0),   # r9 = ventana (ns)
        b.call(b.HELPER_KTIME), b.insn(0x1F, 0, 8), ("jgt_reg", 9, 0, "allow"),     # fuera, en esta ventana
        "wseen",
        *_vt_counted(fds, "wcounted" if live else "allow", "wnew"),                  # contado en esta ventana
        *(["wcounted", b.st_dw(10, VT_LONLY, 1)] if live else []),
        "wnew",
        *_vt_fresh(off, fds, "allow", "wold", "wf"),
        "wold",
        *_vt_walk(off, fds, "w", "hit", "wout"),
        "wout",
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -56),
        b.ld_map_fd(1, fds["vout"]), b.mov_reg(2, 10), b.add_imm(2, VT_OK), b.mov_reg(3, 10), b.add_imm(3, -56),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "allow")]


def _vt_recent(off: dict, fds: dict, yes: str, no: str) -> list:
    """r1 = un inodo: a `yes` si está en vcreated desde hace menos de VT_RECENT_S; si no, a `no`. Usa [r10-48..-33]."""
    return [*_vt_created_key(off, no),
            b.ld_map_fd(1, fds["vcreated"]), b.mov_reg(2, 10), b.add_imm(2, -48), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, no), b.ldx_dw(8, 0, 0), ("jeq_imm", 8, 0, no),   # 0: marcado como de antes
            b.call(b.HELPER_KTIME), b.insn(0x1F, 0, 8), b.insn(0x37, 0, 0, 0, 1_000_000_000),
            ("jgt_imm", 0, VT_RECENT_S, no), ("ja", yes)]


def _vt_unrecent(off: dict, fds: dict) -> list:
    """r7 = un dentry de directorio: él y los de encima, hasta la raíz del árbol, dejan de contar como recién creados
    (lo que se mete en ellos no es nuevo). Acaba en «dirin_done»."""
    out = []
    for i in range(VT_DEPTH):
        out += [b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, f"un{i}"),
                *_vt_created_key(off, f"un{i}"),
                b.st_dw(10, -56, 0), b.ld_map_fd(1, fds["vcreated"]), b.mov_reg(2, 10), b.add_imm(2, -48),
                b.mov_reg(3, 10), b.add_imm(3, -56), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
                b.ldx_dw(2, 10, -48), b.stx_dw(10, 2, -24), b.ldx_w(2, 10, -40), b.stx_dw(10, 2, -16),
                b.ld_map_fd(1, fds["vtrees"]), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, "dirin_done"),
                f"un{i}", b.ldx_dw(2, 7, off["d_parent"]), ("jeq_imm", 2, 0, "dirin_done"),
                ("jeq_reg", 2, 7, "dirin_done"), b.mov_reg(7, 2)]
    return out + [("ja", "dirin_done")]


def _vt_task_read(off: dict, path: tuple, slot: int, size: int = 8) -> list:
    """[r10+slot] = current->path[0]->path[1]… (probe_read_kernel por cada salto; 0 si un puntero falta). Usa r0-r3."""
    out = [b.call(HELPER_CURRENT_TASK), b.mov_reg(2, 0)]
    for i, field in enumerate(path):
        last = i == len(path) - 1
        out += [b.add_imm(2, off[field]), b.st_dw(10, slot, 0), *_probe(slot, size if last else 8, 2)]
        if not last:
            out += [b.ldx_dw(2, 10, slot), ("jeq_imm", 2, 0, f"tr{slot}_{len(path)}_{path[0]}")]
    return out + [f"tr{slot}_{len(path)}_{path[0]}"]


def _vt_stop_ready(off: dict, fds: dict) -> bool:
    return all(fds.get(m) is not None for m in ("vstop", "vstopped")) and \
        all(off.get(k) is not None for k in ("group_leader", "start_boottime"))


def _vt_stop(off: dict, fds: dict) -> list:
    """Pasado el presupuesto, quien escribe por una proyección compartida se detiene (SIGSTOP al actual, a nadie más),
    salvo si su sesión tiene una ventana, o si su cgroup (el de su servicio, su contenedor o su pod: vt_cg_count) no
    lleva al menos presupuesto/VT_CG_SHARE en la ventana (lo gastó otro), mientras lo así dejado pasar en la cuenta y el
    árbol no pase de eso mismo. Si sigue escribiendo mientras está
    detenido (en la misma llamada, o porque lo reanudó un depurador) o lo están depurando, SIGKILL. Se apunta solo si la
    señal salió: vstop[{tgid, árbol}] = {cuenta << 32 | árbol, veces, comm, nacimiento, hasta, señal}, y vstopped[tgid] =
    {nacimiento, hasta} para que nadie lo reanude antes (vt_kill, vt_ptrace). El gate lo reanuda al acabar la ventana.
    Acaba en «allow»."""
    if not _vt_stop_ready(off, fds):
        return [("ja", "allow")]
    out = [*_vt_window(off, fds, "allow", "stop"),
           "stop",
           b.call(HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, VT_SK), b.stx_w(10, 0, VT_TGK),
           b.ldx_w(1, 10, -40), b.stx_w(10, 1, VT_SK + 4),
           *_vt_task_read(off, ("group_leader", "start_boottime"), VT_BIRTH),
           b.call(b.HELPER_KTIME), b.stx_dw(10, 0, VT_NOW),
           b.st_w(10, -4, 2), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, VT_NOW),
           b.insn(0x0F, 2, 1), b.stx_dw(10, 2, VT_UNTIL)]                     # hasta: ahora + una ventana
    if fds.get("vcgc") is not None:   # lo contado de su cgroup (esta página también: se escribe), frente a un décimo
        share = [b.ldx_dw(1, 10, VT_BUD), b.insn(0x37, 1, 0, 0, VT_CG_SHARE)]   # r1 = presupuesto / VT_CG_SHARE
        out += [*_vt_cg_count(fds, "so"), b.mov_imm(6, 0),
                b.ld_map_fd(1, fds["vcgc"]), b.mov_reg(2, 10), b.add_imm(2, VT_GK), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "s_share"), b.ldx_dw(6, 0, 8),
                "s_share", *share, ("jgt_reg", 1, 6, "s_excuse"), ("ja", "s_go"),
                # su cgroup hizo poco: lo gastó otro. Lo así dejado pasar, de todos los cgroups de la cuenta en el árbol
                # (la clave con cgroup 0), tampoco pasa de un décimo: muchos cgroups pequeños no lo esquivan
                "s_excuse", b.st_dw(10, VT_GK, 0), *_vt_cg_count(fds, "sx"),
                b.ld_map_fd(1, fds["vcgc"]), b.mov_reg(2, 10), b.add_imm(2, VT_GK), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "allow"), b.ldx_dw(6, 0, 8), *share, ("jgt_reg", 6, 1, "s_go"), ("ja", "allow"),
                "s_go"]
    out += [b.mov_imm(9, SIGSTOP),
            # aún detenido (el mismo nacimiento, antes de «hasta»): sigue escribiendo
            b.ld_map_fd(1, fds["vstopped"]), b.mov_reg(2, 10), b.add_imm(2, VT_TGK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "s_rec"), b.ldx_dw(1, 0, 0), b.ldx_dw(2, 10, VT_BIRTH), ("jne_reg", 1, 2, "s_rec"),
            b.ldx_dw(1, 0, 8), b.ldx_dw(2, 10, VT_NOW), ("jgt_reg", 2, 1, "s_rec"),
            b.mov_imm(9, SIGKILL),
            "s_rec",
            b.ld_map_fd(1, fds["vstop"]), b.mov_reg(2, 10), b.add_imm(2, VT_SK), b.call(b.HELPER_MAP_LOOKUP),
            b.mov_reg(7, 0), ("jeq_imm", 7, 0, "s_trace"),
            b.ldx_dw(1, 7, 32), b.ldx_dw(2, 10, VT_BIRTH), ("jeq_reg", 1, 2, "s_trace"),     # otro proceso con ese pid
            b.mov_imm(7, 0),
            "s_trace"]
    if off.get("task_ptrace") is not None:   # lo están depurando: un depurador lo puede reanudar sin señal
        out += [*_vt_task_read(off, ("task_ptrace",), VT_TMP, 4), b.ldx_w(1, 10, VT_TMP),
                ("jeq_imm", 1, 0, "s_send"), b.mov_imm(9, SIGKILL)]
    out += ["s_send", b.mov_reg(1, 9), b.call(HELPER_SEND_SIGNAL), ("jne_imm", 0, 0, "allow"),   # solo si salió
            ("jeq_imm", 7, 0, "s_new"), b.mov_imm(1, 1), b.atomic_add_dw(7, 1, 8), b.ldx_dw(1, 10, VT_UNTIL),
            b.stx_dw(7, 1, 40), b.stx_dw(7, 9, 48), ("ja", "s_held"),
            "s_new", b.ldx_dw(1, 10, -40), b.stx_dw(10, 1, VT_SV), b.st_dw(10, VT_SV + 8, 1),
            b.st_dw(10, VT_SV + 16, 0), b.st_dw(10, VT_SV + 24, 0),
            b.mov_reg(1, 10), b.add_imm(1, VT_SV + 16), b.mov_imm(2, 16), b.call(HELPER_COMM),
            b.ldx_dw(1, 10, VT_BIRTH), b.stx_dw(10, 1, VT_SV + 32), b.ldx_dw(1, 10, VT_UNTIL),
            b.stx_dw(10, 1, VT_SV + 40), b.stx_dw(10, 9, VT_SV + 48),
            b.ld_map_fd(1, fds["vstop"]), b.mov_reg(2, 10), b.add_imm(2, VT_SK), b.mov_reg(3, 10),
            b.add_imm(3, VT_SV), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            "s_held", *_vt_hold(fds, "vstopped"), ("ja", "allow")]
    return out


def _vt_hold(fds: dict, name: str) -> list:
    """map[tgid de VT_TGK] = {nacimiento, hasta}. Usa r0-r4."""
    return [b.ldx_dw(1, 10, VT_BIRTH), b.stx_dw(10, 1, VT_HV), b.ldx_dw(1, 10, VT_UNTIL), b.stx_dw(10, 1, VT_HV + 8),
            b.ld_map_fd(1, fds[name]), b.mov_reg(2, 10), b.add_imm(2, VT_TGK), b.mov_reg(3, 10), b.add_imm(3, VT_HV),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]


def _vt_cg_key(fds: dict) -> list:
    """[VT_GK] = {el cgroup que cuenta, cuenta << 32 | árbol}. El cgroup, el antepasado de VT_CG_LEVEL (el de su
    servicio o contenedor: uno hijo recién creado no estrena cuenta); si ese es de los que agrupan servicios o pods
    (vcgdeep, lo pone el gate: deep_levels), el de más abajo que dice (el servicio, el pod); sin antepasado, el suyo. Usa
    r0-r3."""
    if fds.get("vcgc") is None:
        return []
    out = [b.mov_imm(1, VT_CG_LEVEL), b.call(HELPER_ANCESTOR_CGROUP), ("jne_imm", 0, 0, "ck_have"),
           b.call(HELPER_CURRENT_CGROUP),
           "ck_have", b.stx_dw(10, 0, VT_GK)]
    if fds.get("vcgdeep") is not None:
        out += [b.ld_map_fd(1, fds["vcgdeep"]), b.mov_reg(2, 10), b.add_imm(2, VT_GK), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "ck_key"), b.ldx_w(1, 0, 0), b.call(HELPER_ANCESTOR_CGROUP),
                ("jeq_imm", 0, 0, "ck_key"), b.stx_dw(10, 0, VT_GK)]
    return out + ["ck_key", b.ldx_dw(1, 10, -40), b.stx_dw(10, 1, VT_GK + 8)]


def _vt_cg_count(fds: dict, tag: str = "cg") -> list:
    """vcgc[[VT_GK]] += 1 en su ventana: lo contado o escrito (no lo negado) de cada cgroup de la cuenta. Usa r0-r7."""
    if fds.get("vcgc") is None:
        return []
    return [b.st_w(10, -4, 2), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, f"{tag}_done"), b.ldx_dw(6, 0, 0),   # r6 = ventana (ns)
            b.ld_map_fd(1, fds["vcgc"]), b.mov_reg(2, 10), b.add_imm(2, VT_GK), b.call(b.HELPER_MAP_LOOKUP),
            b.mov_reg(7, 0), b.call(b.HELPER_KTIME), ("jeq_imm", 7, 0, f"{tag}_new"),
            b.mov_reg(2, 0), b.ldx_dw(3, 7, 0), b.insn(0x1F, 2, 3), ("jgt_reg", 2, 6, f"{tag}_roll"),
            b.mov_imm(1, 1), b.atomic_add_dw(7, 1, 8), ("ja", f"{tag}_done"),
            f"{tag}_roll", b.stx_dw(7, 0, 0), b.st_dw(7, 8, 1), ("ja", f"{tag}_done"),
            f"{tag}_new", b.stx_dw(10, 0, VT_GV), b.st_dw(10, VT_GV + 8, 1),
            b.ld_map_fd(1, fds["vcgc"]), b.mov_reg(2, 10), b.add_imm(2, VT_GK), b.mov_reg(3, 10), b.add_imm(3, VT_GV),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            f"{tag}_done"]


def valuable_guard_program(off: dict, fds: dict, kind: str) -> bytes:
    """task_kill(p, info, sig, cred) y ptrace_access_check(child, mode): a un proceso que el freno detuvo (vstopped, el
    mismo nacimiento y antes de «hasta») no lo reanuda nadie (SIGCONT) ni lo engancha un depurador, salvo el gate
    (vself: su tgid y su nacimiento) o la sesión con la ventana de una cuenta. Lo que reanuda quien puede deja de
    retenerse: su «hasta», a 0 en vstopped y en vstop (en cada árbol)."""
    out = [b.mov_reg(6, 1)]
    if kind == "kill":
        out += [b.ldx_dw(2, 6, 16), ("jne32_imm", 2, SIGCONT, "allow")]
    else:
        out += [b.ldx_dw(2, 6, 8), b.and_imm(2, PTRACE_MODE_ATTACH), ("jeq_imm", 2, 0, "allow")]
    out += [b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"), b.ldx_w(1, 7, off["tgid"]), b.stx_w(10, 1, VT_TGK),
            b.ld_map_fd(1, fds["vstopped"]), b.mov_reg(2, 10), b.add_imm(2, VT_TGK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "allow"), b.mov_reg(8, 0),
            b.ldx_dw(1, 7, off["group_leader"]), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(1, 1, off["start_boottime"]),
            b.ldx_dw(2, 8, 0), ("jne_reg", 1, 2, "allow"),                     # otro proceso con ese pid
            b.call(b.HELPER_KTIME), b.ldx_dw(1, 8, 8), ("jgt_reg", 0, 1, "allow"),   # ya pasó
            # el gate
            b.call(HELPER_PID_TGID), b.rsh_imm(0, 32), b.mov_reg(9, 0), b.st_w(10, -4, 0),
            b.ld_map_fd(1, fds["vself"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "g_win"), b.ldx_dw(1, 0, 0), ("jne_reg", 1, 9, "g_win"), b.ldx_dw(6, 0, 8),
            *_vt_task_read(off, ("group_leader", "start_boottime"), VT_BIRTH),
            b.ldx_dw(1, 10, VT_BIRTH), b.insn(0x37, 1, 0, 0, NSEC_PER_TICK), ("jeq_reg", 1, 6, "g_release"),
            "g_win", *_vt_window(off, fds, "g_release", "g_deny"),
            "g_deny", *kept.refuse([b.mov_imm(0, -b.EPERM)], kept.FILES),
            # reanudado por quien puede: deja de retenerse (su página siguiente vuelve a ser la primera)
            "g_release",
            b.ld_map_fd(1, fds["vstopped"]), b.mov_reg(2, 10), b.add_imm(2, VT_TGK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "allow"), b.st_dw(0, 8, 0),
            b.ldx_w(1, 10, VT_TGK), b.stx_w(10, 1, VT_SK)]
    for i in range(1, VT_TREES_MAX + 1):   # vstop[{tgid, árbol}]: su «hasta» también
        out += [b.st_w(10, VT_SK + 4, i), b.ld_map_fd(1, fds["vstop"]), b.mov_reg(2, 10), b.add_imm(2, VT_SK),
                b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, f"g_r{i}"), b.st_dw(0, 40, 0), f"g_r{i}"]
    out += [("ja", "allow"),
            "allow", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(out)


def _vt_count_window(off: dict, fds: dict) -> list:
    """Al contar: [VT_WINF] = 1 si quien escribe es de una sesión con la ventana de una cuenta abierta (no se frena; lo
    tocado se suma en vwinused[{loginuid, sesión, árbol}] para el aviso al cerrarla), 0 si no. r8 = el árbol otra vez
    (de [r10-40]); usa r0-r5, r7 y r9."""
    if not _vt_window_ready(off, fds) or fds.get("vwinused") is None:
        return [b.st_dw(10, VT_WINF, 0)]
    return [*_vt_window(off, fds, "cw_yes", "cw_no"),
            "cw_yes", b.st_dw(10, VT_WINF, 1),
            b.ldx_dw(1, 10, VT_WIN), b.stx_dw(10, 1, VT_UK), b.ldx_w(1, 10, -40), b.stx_w(10, 1, VT_UK + 8),
            b.st_w(10, VT_UK + 12, 0),
            b.ld_map_fd(1, fds["vwinused"]), b.mov_reg(2, 10), b.add_imm(2, VT_UK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "cw_new"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "cw_go"),
            "cw_new", b.st_dw(10, VT_UV, 1),
            b.ld_map_fd(1, fds["vwinused"]), b.mov_reg(2, 10), b.add_imm(2, VT_UK), b.mov_reg(3, 10),
            b.add_imm(3, VT_UV), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "cw_go"),
            "cw_no", b.st_dw(10, VT_WINF, 0),
            "cw_go", b.ldx_w(8, 10, -40)]


def _vt_total(fds: dict) -> list:
    """r8 = el árbol: vtotal[árbol] += 1 en su ventana, de todas las cuentas (para aprender: lo que se toca a la vez);
    al pasar la ventana, la que acabó queda en [16, 32). r8 sigue igual; usa r0-r7."""
    if fds.get("vtotal") is None:
        return []
    return [b.stx_w(10, 8, VT_TK), b.ld_map_fd(1, fds["vtotal"]), b.mov_reg(2, 10), b.add_imm(2, VT_TK),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "tt_done"), b.mov_reg(7, 0),
            b.st_w(10, -4, 2), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "tt_done"), b.ldx_dw(6, 0, 0),   # r6 = ventana (ns)
            b.call(b.HELPER_KTIME), b.mov_reg(2, 0), b.ldx_dw(3, 7, 0), b.insn(0x1F, 2, 3),
            ("jgt_reg", 2, 6, "tt_roll"),
            b.mov_imm(1, 1), b.atomic_add_dw(7, 1, 8), ("ja", "tt_done"),
            "tt_roll", b.ldx_dw(1, 7, 0), b.stx_dw(7, 1, 16), b.ldx_dw(1, 7, 8), b.stx_dw(7, 1, 24),
            b.stx_dw(7, 0, 0), b.st_dw(7, 8, 1),
            "tt_done"]


def _vt_tree_budget(fds: dict, tag: str = "tb", slot: int = -40) -> list:
    """r1 = el presupuesto general, r8 = el árbol: si ese árbol tiene uno propio (vtbudget: el suyo, o el techo mientras
    aprende), r1 = ese; y si esa cuenta tiene uno aprendido en ese árbol (vabudget[{cuenta, árbol}], la clave en [slot]), ese. r6-r9
    siguen igual; usa r0-r5 y [VT_BUD]."""
    if fds.get("vtbudget") is None:
        return []
    out = [b.stx_dw(10, 1, VT_BUD), b.stx_w(10, 8, -4),
           b.ld_map_fd(1, fds["vtbudget"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, f"{tag}_own"), b.ldx_dw(2, 0, 0), ("jeq_imm", 2, 0, f"{tag}_own"),
           b.stx_dw(10, 2, VT_BUD), f"{tag}_own"]
    if fds.get("vabudget") is not None:
        out += [b.ld_map_fd(1, fds["vabudget"]), b.mov_reg(2, 10), b.add_imm(2, slot), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, f"{tag}_done"), b.ldx_dw(2, 0, 0), ("jeq_imm", 2, 0, f"{tag}_done"),
                b.stx_dw(10, 2, VT_BUD)]
    return out + [f"{tag}_done", b.ldx_dw(1, 10, VT_BUD)]


def _vt_live_ready(off: dict, fds: dict) -> bool:
    return all(off.get(k) is not None for k in ("f_mapping", "mapping_host", "mmap_writable", "i_generation")) and \
        all(fds.get(m) is not None for m in ("vlive", "vlivecnt", "vtlcap", "vabudget", "vhostuid", "vliveflag",
                                               "vlbudget", "vllearn", "vlscan"))


def _vt_live_cnt(fds: dict, slot: int, tag: str) -> list:
    """r6 = vlivecnt[[slot]] (0 si no hay). Usa r0-r3."""
    return [b.mov_imm(6, 0), b.ld_map_fd(1, fds["vlivecnt"]), b.mov_reg(2, 10), b.add_imm(2, slot),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, f"{tag}_z"), b.ldx_dw(6, 0, 0), f"{tag}_z"]


def _vt_live_put(fds: dict, slot: int, src: int, full: str = "lv_deny") -> list:
    """vlivecnt[[slot]] = r<src> (src: r6-r9); si no cabe, a `full`: se niega (una cuenta sin contador no tendría tope). Usa
    r0-r5 y [VT_LCTX + 16] de paso."""
    return [b.stx_dw(10, src, VT_LCTX + 16), b.ld_map_fd(1, fds["vlivecnt"]), b.mov_reg(2, 10), b.add_imm(2, slot),
            b.mov_reg(3, 10), b.add_imm(3, VT_LCTX + 16), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            ("jne_imm", 0, 0, full)]


def _vt_live_scan(fds: dict, evict: int, tag: str) -> list:
    """El recorrido de vlive (_vt_live_cb) para la cuenta [VT_LCK] en su árbol: [VT_LCTX + 16] sus vivas y
    [VT_LCTX + 24] las de la reserva, de verdad; con `evict`, además se borra una viva de la cuenta marcada como la que más
    lleva (el mapa lleno lo paga ella). Las cuentas empiezan en cero leyendo la dirección 0 (el ayudante deja ceros y el
    verificador no sabe qué hay): con un 0 escrito sigue su valor vuelta a vuelta, y o no termina (desde 6.7) o da por
    hecho que solo hubo una (antes) y quita ramas. Usa r0-r5."""
    return [b.mov_reg(1, 10), b.add_imm(1, VT_LCTX + 16), b.mov_imm(2, 24), b.mov_imm(3, 0),
            b.call(HELPER_PROBE_READ_KERNEL),
            b.ldx_dw(1, 10, VT_LCTX + 32), b.add_imm(1, evict), b.stx_dw(10, 1, VT_LCTX + 32),
            b.ldx_dw(1, 10, VT_LCK), b.stx_dw(10, 1, VT_LCTX), b.ldx_w(1, 10, VT_LCK), b.stx_dw(10, 1, VT_LCTX + 8),
            *b.for_each(fds["vlive"], "lv_cb")]


def _vt_live_again(fds: dict, tag: str) -> list:
    """Antes de recorrer lo vivo por la cuenta [VT_LCK]: si sus recorridos que acabaron en un no le dejan a deber más de
    LIVE_AGAIN_FREE_NS (vlscan, _vt_live_no), a «deny»; si no, [VT_LT0] = ahora. Usa r0-r3 y r6."""
    return [b.call(b.HELPER_KTIME), b.stx_dw(10, 0, VT_LT0), b.mov_reg(6, 0), b.add_imm(6, LIVE_AGAIN_FREE_NS),
            b.ld_map_fd(1, fds["vlscan"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCK), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, f"{tag}_ok"), b.ldx_dw(1, 0, 0), ("jgt_reg", 1, 6, "lv_deny"), f"{tag}_ok"]


def _vt_live_no(fds: dict) -> list:
    """Un no tras recorrer: vlscan (hasta cuándo debe la cuenta [VT_LCK]) crece en LIVE_AGAIN_X veces lo que tardó este
    recorrido, desde ahora o desde lo que ya debía. Así insistir sin parar cuesta como mucho una parte fija de una CPU, con
    las vivas que haya, y un no suelto no hace esperar a quien enseguida suelta algo y vuelve a pedir."""
    return [b.call(b.HELPER_KTIME), b.stx_dw(10, 0, VT_LCTX + 24), b.ldx_dw(2, 10, VT_LT0), b.insn(0x1F, 0, 2),
            b.insn(0x27, 0, 0, 0, LIVE_AGAIN_X), b.stx_dw(10, 0, VT_LCTX + 16),
            b.ld_map_fd(1, fds["vlscan"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCK), b.call(b.HELPER_MAP_LOOKUP),
            b.ldx_dw(1, 10, VT_LCTX + 24), ("jeq_imm", 0, 0, "lv_owes"), b.ldx_dw(2, 0, 0),
            ("jge_reg", 1, 2, "lv_owes"), b.mov_reg(1, 2),
            "lv_owes", b.ldx_dw(2, 10, VT_LCTX + 16), b.insn(0x0F, 1, 2), b.stx_dw(10, 1, VT_LCTX + 16),
            b.ld_map_fd(1, fds["vlscan"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCK), b.mov_reg(3, 10),
            b.add_imm(3, VT_LCTX + 16), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "lv_deny")]


def _vt_live(off: dict, fds: dict) -> list:
    """ktrees-map: una proyección compartida con escritura de un fichero de un árbol (mmap, mprotect) es una proyección
    viva de esa cuenta en ese árbol (vlive: {cuenta|árbol, ino, generación} → {address_space, de la reserva}). Una llamada
    en curso (una preadv sobre muchas) solo escribe en lo concedido. La cuenta, solo aquí, es la del dueño del espacio de
    usuarios (_vt_userns_owner) o, si no existe en el host (vhostuid), su contenedor conocido (vctr: uno para el
    contenedor entero): [VT_LCK]; lo aprendido se busca con esa misma cuenta. Sus vivas no pasan de su presupuesto (VT_BUD:
    el aprendido por ventana, vabudget, o el de lo vivo, vlbudget, el mayor; o el del árbol). Sin ninguno aprendido,
    VT_LIVE_G le son suyas (del host o de un contenedor); lo que pase de eso sale de la reserva del árbol (vtlcap), que es
    un techo: llena, lo que saldría de ella se niega a todas las cuentas (lo suyo no lo pierde ninguna por lo que haga
    otra). En un árbol que aún aprende lo vivo (vllearn) se apunta y no se niega. A la marcada «por encima» (lo sembrado le
    sobraba: VT_LF_OVER), su siguiente nueva. Las cuentas (vlivecnt) solo suben: en el tope se recorren las vivas
    (bpf_for_each_map_elem: las muertas, fuera) y se cuentan de verdad; tras muchos noes seguidos, ese recorrido
    espera (_vt_live_no). El mapa lleno: se barre y paga quien más lleva; si aun así no cabe, no. Con la ventana de una cuenta,
    nada. Las claves: [VT_LK + 8] ino y [VT_LK + 16] generación (de antes), [VT_LV] el address_space; [-40]
    cuenta|árbol."""
    ctr = []
    if fds.get("vctr") is not None:   # un uid que no es del host, dentro de un contenedor que el gate conoce: el contenedor
        for lv in range(2, 7):
            ctr += [b.mov_imm(1, lv), b.call(HELPER_ANCESTOR_CGROUP), ("jeq_imm", 0, 0, "lv_noctr"),
                    b.stx_dw(10, 0, VT_LCTX), b.ld_map_fd(1, fds["vctr"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCTX),
                    b.call(b.HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "lv_ctr")]
        ctr += [("ja", "lv_noctr"),
                "lv_ctr", b.ldx_w(1, 0, 0), b.insn(0x44, 1, 0, 0, VT_WHO_CTR - (1 << 32)), _lsh(1, 32),
                b.ldx_w(2, 10, -40), b.insn(0x4F, 1, 2), b.stx_dw(10, 1, VT_LCK), b.st_dw(10, VT_LG, VT_LIVE_G),
                ("ja", "lv_class")]
    owner = []
    if _vt_userns_ready(off):         # el dueño del espacio de usuarios (root y los hilos del núcleo, ellos mismos)
        owner = [b.ldx_dw(0, 10, -40), b.rsh_imm(0, 32), ("jeq_imm", 0, 0, "lv_own"), b.mov_reg(1, 0),
                 b.rsh_imm(1, 31), ("jne_imm", 1, 0, "lv_own"), _lsh(0, 32), *_vt_userns_owner(off, "lvo"),
                 b.ldx_w(2, 10, -40), b.insn(0x4F, 0, 2), b.stx_dw(10, 0, VT_LCK), "lv_own"]
    return [
        b.ldx_dw(1, 10, VT_WINF), ("jne_imm", 1, 0, "lv_done"),
        # de quién cuenta y cuánto le es suyo: aprendida (todo su presupuesto, fuera de la reserva), del host o de un
        # contenedor (VT_LIVE_G), o ninguna de las dos (todo de la reserva)
        b.ldx_dw(1, 10, -40), b.stx_dw(10, 1, VT_LCK), *owner,
        b.st_dw(10, VT_LG, 0), b.st_dw(10, VT_LV + 8, 0),
        b.ld_map_fd(1, fds["vabudget"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCK), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "lv_class"), b.st_dw(10, VT_LV + 8, 1),
        b.ldx_dw(1, 10, VT_LCK), b.rsh_imm(1, 32), b.stx_w(10, 1, -4),
        b.ld_map_fd(1, fds["vhostuid"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "lv_nohost"), b.st_dw(10, VT_LG, VT_LIVE_G), ("ja", "lv_class"),
        "lv_nohost", *ctr,
        "lv_noctr",
        "lv_class",
        # el presupuesto que vale: el del árbol, el aprendido por ventana y el aprendido de lo vivo
        b.st_w(10, -4, 1), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "lv_done"), b.ldx_dw(1, 0, 0), b.ldx_w(8, 10, -40),
        *_vt_tree_budget(fds, "lvb", VT_LCK),
        b.ld_map_fd(1, fds["vlbudget"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCK), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "lv_go"), b.st_dw(10, VT_LV + 8, 0), b.ldx_dw(2, 0, 0), b.ldx_dw(1, 10, VT_BUD),
        ("jge_reg", 1, 2, "lv_go"), b.stx_dw(10, 2, VT_BUD),
        "lv_go",
        b.ldx_dw(1, 10, VT_LCK), b.stx_dw(10, 1, VT_LK), b.st_w(10, VT_LK + 20, 0),
        b.ld_map_fd(1, fds["vlive"]), b.mov_reg(2, 10), b.add_imm(2, VT_LK), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "lv_new"), b.ldx_dw(1, 10, VT_LV), b.stx_dw(0, 1, 0), ("ja", "lv_done"),   # ya viva
        "lv_new",
        # el árbol aún aprende lo vivo: se apunta (si cabe) y pasa
        b.ldx_w(1, 10, -40), b.stx_w(10, 1, -4),
        b.ld_map_fd(1, fds["vllearn"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "lv_fixed"), b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, "lv_fixed"), b.st_dw(10, VT_LV + 8, 0),
        b.ld_map_fd(1, fds["vlive"]), b.mov_reg(2, 10), b.add_imm(2, VT_LK), b.mov_reg(3, 10), b.add_imm(3, VT_LV),
        b.mov_imm(4, BPF_NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("jne_imm", 0, 0, "lv_done"),
        *_vt_live_cnt(fds, VT_LCK, "lvl"), b.add_imm(6, 1), *_vt_live_put(fds, VT_LCK, 6, "lv_done"), ("ja", "lv_done"),
        "lv_fixed",
        # la marcada «por encima» (lo sembrado le sobraba): no
        b.ld_map_fd(1, fds["vliveflag"]), b.mov_reg(2, 10), b.add_imm(2, VT_LCK), b.call(b.HELPER_MAP_LOOKUP),
        b.mov_imm(7, 0), ("jeq_imm", 0, 0, "lv_noflag"), b.ldx_dw(7, 0, 0),
        "lv_noflag", b.mov_reg(1, 7), b.and_imm(1, VT_LF_OVER), ("jne_imm", 1, 0, "lv_deny"),
        b.ldx_w(1, 10, -40), b.stx_w(10, 1, VT_LPK), b.mov_imm(1, VT_POOL - (1 << 32)), b.stx_w(10, 1, VT_LPK + 4),
        # su presupuesto: en el tope, recorrer; si sigue, no
        *_vt_live_cnt(fds, VT_LCK, "lva"), b.ldx_dw(1, 10, VT_BUD), ("jge_reg", 6, 1, "lv_scan"),
        "lv_inbud",
        b.ldx_dw(1, 10, VT_LV + 8), ("jeq_imm", 1, 0, "lv_add"),                    # aprendida: lo suyo
        b.ldx_dw(1, 10, VT_LG), ("jgt_reg", 1, 6, "lv_mine"),                       # dentro de su mínimo
        # de la reserva: llena (contada de verdad), no, a ninguna cuenta; lo suyo (VT_LIVE_G) no lo toca nadie
        *_vt_live_cnt(fds, VT_LPK, "lvp"), b.mov_reg(9, 6),
        b.st_w(10, -4, 0), b.ldx_w(1, 10, -40), b.stx_w(10, 1, -4),
        b.ld_map_fd(1, fds["vtlcap"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "lv_add"), b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, "lv_add"), ("jgt_reg", 1, 9, "lv_add"),
        # el recorrido cuenta también las suyas: si ya caben en lo suyo, no salen de la reserva
        *_vt_live_again(fds, "lvq"),
        *_vt_live_scan(fds, 0, "lvt"), b.ldx_dw(9, 10, VT_LCTX + 24), b.ldx_dw(6, 10, VT_LCTX + 16),
        *_vt_live_put(fds, VT_LPK, 9), *_vt_live_put(fds, VT_LCK, 6),
        b.ldx_dw(1, 10, VT_LG), ("jgt_reg", 1, 6, "lv_mine"),
        b.st_w(10, -4, 0), b.ldx_w(1, 10, -40), b.stx_w(10, 1, -4),
        b.ld_map_fd(1, fds["vtlcap"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "lv_add"), b.ldx_dw(1, 0, 0), ("jgt_reg", 1, 9, "lv_add"),
        "lv_no", *_vt_live_no(fds),
        "lv_mine", b.st_dw(10, VT_LV + 8, 0),                                       # (lo suyo no cuenta en la reserva)
        "lv_add",
        b.ld_map_fd(1, fds["vlive"]), b.mov_reg(2, 10), b.add_imm(2, VT_LK), b.mov_reg(3, 10), b.add_imm(3, VT_LV),
        b.mov_imm(4, BPF_NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, "lv_added"),
        # lleno: se barre (y paga la que más lleva) y otra vez; si no, no
        *_vt_live_again(fds, "lvg"), *_vt_live_scan(fds, 1, "lvf"),
        b.ld_map_fd(1, fds["vlive"]), b.mov_reg(2, 10), b.add_imm(2, VT_LK), b.mov_reg(3, 10), b.add_imm(3, VT_LV),
        b.mov_imm(4, BPF_NOEXIST), b.call(b.HELPER_MAP_UPDATE), ("jne_imm", 0, 0, "lv_no"),
        "lv_added",
        *_vt_live_cnt(fds, VT_LCK, "lvc"), b.add_imm(6, 1), *_vt_live_put(fds, VT_LCK, 6),
        b.ldx_dw(1, 10, VT_LV + 8), ("jeq_imm", 1, 0, "lv_done"),
        *_vt_live_cnt(fds, VT_LPK, "lvd"), b.add_imm(6, 1), *_vt_live_put(fds, VT_LPK, 6),
        ("ja", "lv_done"),
        # en su tope: las vivas de verdad (las muertas, fuera); si sigue en el tope, no
        "lv_scan", *_vt_live_again(fds, "lvr"),
        *_vt_live_scan(fds, 0, "lvs"),
        b.ldx_dw(6, 10, VT_LCTX + 16), *_vt_live_put(fds, VT_LCK, 6), b.ldx_dw(1, 10, VT_BUD), ("jge_reg", 6, 1, "lv_no"),
        ("ja", "lv_inbud"),
        "lv_done"]


def _vt_live_cb(off: dict, fds: dict) -> list:
    """El recorrido de vlive (bpf_for_each_map_elem): r1 el mapa, r2 la clave, r3 el valor, r4 la pila de quien llama (en
    VT_LCTX: {objetivo cuenta|árbol, árbol, vivas suyas, vivas de la reserva, borrar una de la marcada}). Una entrada viva:
    su address_space sigue siendo el de ese inodo (host, ino y generación) y le quedan proyecciones con escritura
    (i_mmap_writable > 0); la sembrada desde /proc (sin address_space), viva. Las muertas se borran. Devuelve 0 (seguir)."""
    return [("sub", [
        "lv_cb",
        b.mov_reg(6, 2), b.mov_reg(7, 3), b.mov_reg(8, 4), b.add_imm(8, VT_LCTX),
        b.mov_reg(9, 1),
        b.ldx_dw(1, 7, 0), ("jeq_imm", 1, 0, "cb_live"), b.stx_dw(10, 1, -16),
        b.add_imm(1, off["mapping_host"]), b.mov_reg(3, 1), b.st_dw(10, -8, 0), b.mov_reg(1, 10), b.add_imm(1, -8),
        b.mov_imm(2, 8), b.call(HELPER_PROBE_READ_KERNEL), b.ldx_dw(3, 10, -8), ("jeq_imm", 3, 0, "cb_dead"),
        b.stx_dw(10, 3, -24), b.add_imm(3, off["i_ino"]), b.st_dw(10, -8, 0), b.mov_reg(1, 10), b.add_imm(1, -8),
        b.mov_imm(2, 8), b.call(HELPER_PROBE_READ_KERNEL), b.ldx_dw(1, 10, -8), b.ldx_dw(2, 6, 8),
        ("jne_reg", 1, 2, "cb_dead"),
        b.ldx_dw(3, 10, -24), b.add_imm(3, off["i_generation"]), b.st_dw(10, -8, 0), b.mov_reg(1, 10),
        b.add_imm(1, -8), b.mov_imm(2, 4), b.call(HELPER_PROBE_READ_KERNEL), b.ldx_w(1, 10, -8), b.ldx_w(2, 6, 16),
        ("jne_reg", 1, 2, "cb_dead"),
        b.ldx_dw(3, 10, -16), b.add_imm(3, off["mmap_writable"]), b.st_dw(10, -8, 0), b.mov_reg(1, 10),
        b.add_imm(1, -8), b.mov_imm(2, 4), b.call(HELPER_PROBE_READ_KERNEL), b.ldx_w(1, 10, -8),
        ("jsle32_imm", 1, 0, "cb_dead"),
        "cb_live",
        # el mapa lleno: una viva de la marcada como la que más lleva, fuera (una vez)
        b.ldx_dw(1, 8, 32), ("jne_imm", 1, 1, "cb_count"),
        b.ld_map_fd(1, fds["vliveflag"]), b.mov_reg(2, 6), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "cb_count"),
        b.ldx_dw(1, 0, 0), b.and_imm(1, VT_LF_TOP), ("jeq_imm", 1, 0, "cb_count"),
        b.st_dw(8, 32, 2), ("ja", "cb_dead"),
        "cb_count",
        b.ldx_dw(1, 6, 0), b.ldx_dw(2, 8, 0), ("jne_reg", 1, 2, "cb_pool"),
        b.ldx_dw(1, 8, 16), b.add_imm(1, 1), b.stx_dw(8, 1, 16),
        "cb_pool",
        b.ldx_dw(1, 7, 8), ("jeq_imm", 1, 0, "cb_ret"), b.ldx_w(1, 6, 0), b.ldx_dw(2, 8, 8),
        ("jne_reg", 1, 2, "cb_ret"), b.ldx_dw(1, 8, 24), b.add_imm(1, 1), b.stx_dw(8, 1, 24),
        "cb_ret", b.mov_imm(0, 0), b.exit_(),
        "cb_dead", b.mov_reg(1, 9), b.mov_reg(2, 6), b.call(b.HELPER_MAP_DELETE), b.mov_imm(0, 0), b.exit_()])]


def _vt_window_ready(off: dict, fds: dict) -> bool:
    return off.get("loginuid") is not None and off.get("task_sessionid") is not None and fds.get("vwin") is not None


def _vt_window(off: dict, fds: dict, yes: str, no: str) -> list:
    """A `yes` si quien llama es de la sesión (loginuid, sesión de auditoría) que abrió con su cuenta una ventana de Arx
    que sigue abierta (vwin, la pone el gate); si no, a `no`."""
    if not _vt_window_ready(off, fds):
        return [("ja", no)]
    return [b.call(HELPER_CURRENT_TASK), b.mov_reg(9, 0),
            b.mov_reg(2, 9), b.add_imm(2, off["loginuid"]), *_probe(VT_WIN, 4, 2), ("jne_imm", 0, 0, no),
            b.mov_reg(2, 9), b.add_imm(2, off["task_sessionid"]), *_probe(VT_WIN + 4, 4, 2), ("jne_imm", 0, 0, no),
            b.ld_map_fd(1, fds["vwin"]), b.mov_reg(2, 10), b.add_imm(2, VT_WIN), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, no), b.ldx_dw(8, 0, 0),                           # r8 = hasta cuándo (ns)
            b.call(b.HELPER_KTIME), ("jgt_reg", 8, 0, yes), ("ja", no)]


def _vt_dir_note(off: dict, fds: dict, field: int, tag: str) -> list:
    """vdir[{uid << 32 | árbol, loginuid de quien llama}] (lo primero en [r10-40]): +1 en el contador `field`
    (DIR_REFUSED o DIR_MOVED). Sin loginuid (o sin poder leerlo), 0xFFFFFFFF."""
    out = [b.ldx_dw(2, 10, -40), b.stx_dw(10, 2, VT_DK), b.st_w(10, VT_DK + 8, -1), b.st_w(10, VT_DK + 12, 0)]
    if off.get("loginuid") is not None:
        out += [b.call(HELPER_CURRENT_TASK), b.mov_reg(2, 0), b.add_imm(2, off["loginuid"]),
                *_probe(VT_DK + 8, 4, 2), ("jeq_imm", 0, 0, f"{tag}_lu"), b.st_w(10, VT_DK + 8, -1), f"{tag}_lu"]
    return out + [
        b.ld_map_fd(1, fds["vdir"]), b.mov_reg(2, 10), b.add_imm(2, VT_DK), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, f"{tag}_new"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, field), ("ja", f"{tag}_done"),
        f"{tag}_new", b.st_dw(10, VT_DV, 0), b.st_dw(10, VT_DV + 8, 0), b.st_dw(10, VT_DV + field, 1),
        b.ld_map_fd(1, fds["vdir"]), b.mov_reg(2, 10), b.add_imm(2, VT_DK), b.mov_reg(3, 10), b.add_imm(3, VT_DV),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        f"{tag}_done"]


def _vt_is_root_or_above(off: dict, fds: dict) -> list:
    """r7 = el dentry que se mueve: si es la raíz de un árbol (vtrees) o una carpeta de encima de uno (vanc), a
    «dirout» con su árbol: sale si no hay ventana. r7 sigue igual."""
    if fds.get("vanc") is None:
        return []
    return [b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "anc_no"),
            b.ldx_dw(2, 1, off["i_ino"]), b.stx_dw(10, 2, -24), b.ldx_dw(2, 1, off["i_sb"]),
            ("jeq_imm", 2, 0, "anc_no"), b.ldx_w(2, 2, off["s_dev"]), b.stx_dw(10, 2, -16),
            b.ld_map_fd(1, fds["vtrees"]), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
            *(_vt_subvol(off, "anc_yes", "anc_up", "anc_s1", fds.get("vtsub")) if _vt_subvol_ready(off) else
              [("jne_imm", 0, 0, "anc_yes")]),
            "anc_up",
            b.ld_map_fd(1, fds["vanc"]), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
            *(_vt_subvol(off, "anc_yes", "anc_no", "anc_s2", fds.get("vansub")) if _vt_subvol_ready(off) else
              [("jeq_imm", 0, 0, "anc_no")]),
            "anc_yes", b.ldx_w(8, 0, 0), b.stx_w(10, 8, VT_SRC_TREE), ("ja", "dirout"),
            "anc_no"]


def _vt_dir_out(off: dict, fds: dict, src: int = 1, dst: int = 3, outside: str = "src", recent: str = "dst") -> list:
    """En un renombre, r7 = el dentry de un directorio que se mueve. Si está dentro de un árbol valioso (sin ser su
    raíz) y no se creó en los últimos VT_RECENT_S:
      · con el destino (new_dentry->d_parent) en el mismo árbol, cuenta uno, y el destino y lo de encima dejan de contar
        como recién creados;
      · con el destino fuera (o en otro árbol), cuenta uno y se apunta en vdir si quien lo mueve es de la sesión que
        abrió una ventana de Arx con su cuenta; si no, se niega y se apunta en vdir.
    Recién creado, o fuera de todo árbol, lo de siempre («src» / «dst»)."""
    return [
        "sdir", *_vt_is_root_or_above(off, fds),
        b.ldx_dw(7, 7, off["d_parent"]), ("jeq_imm", 7, 0, outside),
        *_vt_walk(off, fds, "sd", "sdhit", outside),
        "sdhit", b.ldx_w(8, 0, 0), b.stx_w(10, 8, VT_SRC_TREE),
        b.ldx_dw(7, 6, 8 * src),
        *_vt_fresh(off, fds, recent, "dirold", "kf"),
        "dirold",
        b.ldx_dw(7, 6, 8 * dst), ("jeq_imm", 7, 0, "dirout"), b.ldx_dw(7, 7, off["d_parent"]),
        ("jeq_imm", 7, 0, "dirout"),
        *_vt_walk(off, fds, "nd", "ndhit", "dirout"),
        "ndhit", b.ldx_w(1, 0, 0), b.ldx_w(2, 10, VT_SRC_TREE), ("jne_reg", 1, 2, "dirout"),
        b.ldx_dw(7, 6, 8 * dst), b.ldx_dw(7, 7, off["d_parent"]), ("jeq_imm", 7, 0, "dirin_done"),
        *_vt_unrecent(off, fds),
        "dirin_done", b.ldx_w(8, 10, VT_SRC_TREE), b.st_dw(10, VT_DIROUT, 0), ("ja", "tree"),
        *_vt_dirout(off, fds)]


def _vt_moved_in(off: dict, fds: dict, src: int, dst: int) -> list:
    """En un renombre: lo que entra en un árbol y puede tener proyecciones vivas que el núcleo no contó en él (una carpeta,
    un fichero con proyecciones compartidas con escritura, o uno de overlayfs, cuyas proyecciones son de su capa) suma uno
    en vstate[VT_MOVED], y la siguiente vuelta de arx-vlive lee /proc entero. Lo que ya estaba en un árbol está contado en
    él: un fichero no llega aquí (va a «hit») y una carpeta que sigue en el suyo trae su id en VT_SRC_TREE. Usa r0-r5, r7
    y r8."""
    if off.get("mmap_writable") is None or off.get("i_mapping") is None or off.get("s_magic") is None:
        return []      # (sin ello, ValuableBrake.live_moves es False y la pasada va por reloj)
    return [
        b.ldx_dw(7, 6, 8 * src), ("jeq_imm", 7, 0, "mv_no"), b.ldx_dw(8, 6, 8 * dst), ("jeq_imm", 8, 0, "mv_no"),
        b.ldx_dw(1, 7, off["d_parent"]), b.ldx_dw(2, 8, off["d_parent"]), ("jeq_reg", 1, 2, "mv_no"),
        b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "mv_no"),
        _ldx_h(2, 1, off["i_mode"]), b.and_imm(2, S_IFMT), ("jeq_imm", 2, S_IFDIR, "mv_yes"),
        b.ldx_dw(2, 1, off["i_sb"]), ("jeq_imm", 2, 0, "mv_no"), b.ldx_dw(3, 2, off["s_magic"]),
        ("jeq_imm", 3, OVERLAYFS_SUPER_MAGIC, "mv_yes"),
        b.ldx_dw(2, 1, off["i_mapping"]), ("jeq_imm", 2, 0, "mv_no"), b.ldx_w(3, 2, off["mmap_writable"]),
        ("jsle32_imm", 3, 0, "mv_no"),
        "mv_yes", b.mov_reg(7, 8), *_vt_walk(off, fds, "mv", "mv_hit", "mv_no"),
        "mv_hit", b.ldx_w(1, 0, 0), b.ldx_w(2, 10, VT_SRC_TREE), ("jeq_reg", 1, 2, "mv_no"),
        b.st_w(10, -4, VT_MOVED), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "mv_no"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "mv_no"]


def _vt_dirout(off: dict, fds: dict) -> list:
    """«dirout»: algo sale de un árbol (su id en VT_SRC_TREE). Con la ventana de la sesión, a contar uno y apuntarlo;
    sin ella, a negarlo y apuntarlo."""
    return ["dirout", *_vt_window(off, fds, "dirok", "dirno"),
            *(["dirok", b.ldx_w(8, 10, VT_SRC_TREE), b.st_dw(10, VT_DIROUT, 2), ("ja", "tree")]
              if _vt_window_ready(off, fds) else []),
            "dirno", b.ldx_w(8, 10, VT_SRC_TREE), b.st_dw(10, VT_DIROUT, 1), ("ja", "tree")]


def _vt_mkdir_program(off: dict, fds: dict) -> bytes:
    """fexit de vfs_mkdir: un directorio creado dentro de un árbol valioso se apunta en vcreated, como los ficheros."""
    di, ret = 8 * off["mkdir_dentry"], 8 * off["mkdir_nargs"]
    out = [b.mov_reg(6, 1),
           b.st_w(10, -4, 0), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, "allow"),
           b.ldx_dw(7, 6, ret)]
    if off.get("mkdir_ret_ptr"):
        out += [("jgt_imm", 7, -4096, "allow"), ("jne_imm", 7, 0, "have"), b.ldx_dw(7, 6, di), "have"]
    else:
        out += [("jne_imm", 7, 0, "allow"), b.ldx_dw(7, 6, di)]
    out += [("jeq_imm", 7, 0, "allow"), b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "allow"),
            *_vt_record_created(off, fds, dirs=True),
            "allow", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(out)


def valuable_program(off: dict, fds: dict, kind: str, arg: int) -> bytes:
    """Revisión de L1 (punto 5c): un borrado, renombre o truncado dentro de un árbol valioso cuenta para (cuenta,
    árbol) en una ventana; pasado el presupuesto se niega (EPERM) hasta que pase la ventana: un borrador va como mucho
    a `budget` ficheros por ventana y el gate avisa (vbraked). Arx (_arx_itself) no cuenta.
      · `rename`, inode_rename(old_dir, old_dentry, new_dir, new_dentry): cuenta el fichero que se mueve o, si ese no
        cuenta, el que había en el destino y el renombre sustituye; una vez por llamada. Un directorio de dentro de un
        árbol que sale de él (o va a otro árbol) se niega; dentro del mismo árbol cuenta uno.
      · `open` (file_open): lo que el open crea (también con O_TMPFILE) se apunta en vcreated. Escribir un fichero
        que no se creó hace poco (file_permission con MAY_WRITE, mmap_file y file_mprotect con escritura compartida, la
        primera escritura en una página limpia: do_page_mkwrite) cuenta una vez por fichero y ventana; los ioctl que
        sustituyen contenido (file_ioctl), también."""
    write = kind in ("perm", "mmap", "mprotect", "mkwrite")
    live = kind in ("mmap", "mprotect") and _vt_live_ready(off, fds)   # ktrees-map: las proyecciones vivas
    if kind in ("mprotect", "mkwrite") and any(off.get(k) is None for k in ("vma_flags", "vma_file", "vmf_vma")):
        raise b.BpfError(0, tr("this kernel's BTF lacks what the program needs"))
    if (write or kind in ("open", "rename", "mkdir", "link")) and off.get("i_generation") is None:
        raise b.BpfError(0, tr("this kernel's BTF lacks what the program needs"))
    if kind == "mkdir":
        if off.get("mkdir_dentry") is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks what the program needs"))
        return _vt_mkdir_program(off, fds)
    vstate = [b.st_w(10, -4, 0), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
              b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, "allow")]
    if kind == "open":   # solo lo que el open crea; escribir cuenta en file_permission
        return b.assemble([b.mov_reg(6, 1), *vstate,
                           b.ldx_dw(1, 6, 0), ("jeq_imm", 1, 0, "allow"),
                           b.ldx_w(2, 1, off["f_mode"]), ("jset_imm", 2, FMODE_CREATED, "created"),
                           *([b.ldx_w(2, 1, off["f_flags"]), ("jset_imm", 2, O_TMPFILE_BIT, "created")]
                             if off.get("f_flags") is not None else []),
                           ("ja", "allow"),
                           "created", b.ldx_dw(7, 1, off["f_path"] + off["path_dentry"]), ("jeq_imm", 7, 0, "allow"),
                           b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "allow"),
                           *_vt_record_created(off, fds),
                           "allow", b.mov_imm(0, 0), b.exit_()])
    out = [b.mov_reg(6, 1)]
    if kind == "perm":   # cada read y write del sistema: sin MAY_WRITE, fuera antes de mirar ningún mapa
        out += [b.ldx_dw(2, 6, 8), b.and_imm(2, MAY_WRITE), ("jeq_imm", 2, 0, "allow")]
    out += vstate
    if kind == "perm":
        out += [b.ldx_dw(1, 6, 0), ("jeq_imm", 1, 0, "allow"), *_vt_write_candidate(off, fds)]
    elif kind == "link":   # inode_link(old_dentry, dir, new_dentry): un fichero de dentro no se enlaza fuera
        out += [b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"), b.ldx_dw(1, 7, off["d_inode"]),
                ("jeq_imm", 1, 0, "allow"), ("ja", "sdir"),
                *_vt_dir_out(off, fds, src=0, dst=2, outside="allow", recent="allow")]
    elif kind == "ioctl":   # file_ioctl(file, cmd, arg)
        out += [b.st_dw(10, VT_IOCF, 0), b.ldx_dw(1, 6, 0), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(2, 6, 8),
                b.insn(0x54, 2, 0, 0, IOC_MASK - (1 << 32))]               # and de 32 bits: sin el tamaño
        out += [("jeq32_imm", 2, c, "ioc_file") for c in IOC_ON_FILE]
        out += [("jeq32_imm", 2, c, "ioc_fs") for c in IOC_ON_FS]
        out += [("jeq32_imm", 2, IOC_BTRFS_DESTROY_V2, "ioc_v2"), ("jeq32_imm", 2, IOC_BTRFS_DESTROY, "ioc_dir"),
                ("jeq32_imm", 2, IOC_BCH_DESTROY, "ioc_sub")]
        out += [("ja", "allow"),
                "ioc_file", *_vt_write_candidate(off, fds),
                # un intercambio de bloques en un disco con árbol (su id en vsb): uno, en su cuenta aparte; borrar un
                # subvolumen de bcachefs o uno de btrfs por su id, en un disco con árbol: como una carpeta que sale
                "ioc_fs", b.mov_imm(9, 0), b.st_dw(10, VT_IOCF, 1), ("ja", "ioc_sb"),
                "ioc_v2", b.ldx_dw(3, 6, 16), b.add_imm(3, 16), b.st_dw(10, VT_TMP, 0),
                b.mov_reg(1, 10), b.add_imm(1, VT_TMP), b.mov_imm(2, 8), b.call(HELPER_PROBE_READ_USER),
                ("jne_imm", 0, 0, "ioc_sub"),                                     # sin poder leerlo: por id
                b.ldx_dw(1, 10, VT_TMP), b.and_imm(1, BTRFS_SUBVOL_SPEC_BY_ID), ("jeq_imm", 1, 0, "ioc_dir"),
                "ioc_sub", b.mov_imm(9, 1),
                "ioc_sb", b.ldx_dw(1, 6, 0), b.ldx_dw(1, 1, off["f_inode"]), ("jeq_imm", 1, 0, "allow"),
                b.ldx_dw(2, 1, off["i_sb"]), ("jeq_imm", 2, 0, "allow"), b.ldx_w(2, 2, off["s_dev"]),
                b.stx_w(10, 2, -16), b.ld_map_fd(1, fds["vsb"]), b.mov_reg(2, 10), b.add_imm(2, -16),
                b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), ("jeq_imm", 9, 0, "hit"),
                "ioc_out", b.ldx_w(8, 0, 0), b.stx_w(10, 8, VT_SRC_TREE), ("ja", "dirout"),
                # por su nombre: la carpeta sobre la que se pide, si está en un árbol, encima de uno (también /) o es
                # la raíz de un subvolumen de un disco con árbol
                "ioc_dir", b.ldx_dw(1, 6, 0), b.ldx_dw(7, 1, off["f_path"] + off["path_dentry"]),
                ("jeq_imm", 7, 0, "allow"),
                *([b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "allow"),
                   b.ldx_dw(2, 1, off["i_ino"]), ("jne_imm", 2, BTRFS_FIRST_FREE_OBJECTID, "ioc_nosub"),
                   b.ldx_dw(2, 1, off["i_sb"]), ("jeq_imm", 2, 0, "allow"), b.ldx_dw(3, 2, off["s_magic"]),
                   ("jne32_imm", 3, BTRFS_SUPER_MAGIC - (1 << 32), "ioc_nosub"),
                   b.ldx_w(2, 2, off["s_dev"]), b.stx_w(10, 2, -16), b.ld_map_fd(1, fds["vsb"]), b.mov_reg(2, 10),
                   b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "ioc_out"),
                   "ioc_nosub"] if off.get("s_magic") is not None else []),
                *([b.ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(2, 1, off["i_ino"]),
                   b.stx_dw(10, 2, -24), b.ldx_dw(2, 1, off["i_sb"]), ("jeq_imm", 2, 0, "allow"),
                   b.ldx_w(2, 2, off["s_dev"]), b.stx_dw(10, 2, -16),
                   b.ld_map_fd(1, fds["vanc"]), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
                   ("jne_imm", 0, 0, "ioc_out")] if fds.get("vanc") is not None else []),
                *_vt_walk(off, fds, "io", "ioc_out", "allow"),
                *_vt_dirout(off, fds)]
    elif kind in ("mprotect", "mkwrite"):
        # mprotect(PROT_WRITE) de una proyección compartida de un fichero (file_mprotect), o la primera escritura en
        # una página limpia de una (fentry de do_page_mkwrite): como escribir
        if kind == "mprotect":
            out += [b.ldx_dw(2, 6, 16), b.and_imm(2, PROT_WRITE), ("jeq_imm", 2, 0, "allow"), b.ldx_dw(3, 6, 0)]
        else:
            out += [b.ldx_dw(3, 6, 0), ("jeq_imm", 3, 0, "allow"), b.ldx_dw(3, 3, off["vmf_vma"])]
        out += [("jeq_imm", 3, 0, "allow"), b.ldx_dw(2, 3, off["vma_flags"]), b.and_imm(2, VM_SHARED),
                ("jeq_imm", 2, 0, "allow"), b.ldx_dw(1, 3, off["vma_file"]), ("jeq_imm", 1, 0, "allow"),
                *([b.ldx_dw(2, 1, off["f_mapping"]), b.stx_dw(10, 2, VT_LV)] if live else []),
                *_vt_mapped_dentry(off, fds), *_vt_write_candidate(off, fds, dentry_in_r7=True, live=live)]
    elif kind == "mmap":
        prot, flags = hookmode.map_args()
        out += [b.ldx_dw(2, 6, 8 * prot), b.and_imm(2, PROT_WRITE), ("jeq_imm", 2, 0, "allow"),
                b.ldx_dw(2, 6, 8 * flags), b.and_imm(2, MAP_SHARED), ("jeq_imm", 2, 0, "allow"),
                b.ldx_dw(1, 6, 0), ("jeq_imm", 1, 0, "allow"),
                *([b.ldx_dw(2, 1, off["f_mapping"]), b.stx_dw(10, 2, VT_LV)] if live else []),
                *_vt_write_candidate(off, fds, live=live)]
    elif kind == "rename":
        # (el otro sentido de un intercambio, con el origen y el destino cambiados: hookmode.exchange)
        to = 4 - arg
        moved = _vt_moved_in(off, fds, arg, to)
        out += [*((hookmode.exchange(6, 2, "allow") or []) if arg == 3 else []),
                *([b.st_w(10, VT_SRC_TREE, 0)] if moved else []),
                b.ldx_dw(7, 6, 8 * arg), ("jeq_imm", 7, 0, "src"), b.ldx_dw(1, 7, off["d_inode"]),
                ("jeq_imm", 1, 0, "src"), _ldx_h(2, 1, off["i_mode"]), b.and_imm(2, S_IFMT),
                ("jeq_imm", 2, S_IFDIR, "sdir"),
                "src", *_vt_candidate(off, fds, "dentry", arg, "s", "dst"),
                "dst", *moved, *_vt_candidate(off, fds, "dentry", to, "d", "allow"),
                *_vt_dir_out(off, fds, src=arg, dst=to)]
    else:
        out += _vt_candidate(off, fds, kind, arg, "s", "allow")
    truncating = kind in ("path", "file") and off.get("i_generation") is not None and \
        fds.get("vcreated") is not None and fds.get("vwritten") is not None
    ok = "wrote" if write or truncating else "allow"
    if kind != "link":   # (un enlace entra siempre por «tree», con su árbol en r8)
        out += ["hit",
                b.ldx_w(8, 0, 0),                                                # r8 = el árbol
                b.st_dw(10, VT_DIROUT, 0)]
    out += ["tree",
            *_arx_itself(off, fds, EK, "allow"),                                # (EK: exempt la vuelve a llenar)
            *exempt(off, fds, X_PKGMGR, "allow", "vp"),                         # un gestor de paquetes verificado
            *_vt_who(off, "t"),
            *([b.ldx_dw(1, 10, VT_IOCF), ("jeq_imm", 1, 0, "t_iocf"), b.mov_imm(0, 0),
               b.insn(0x44, 0, 0, 0, WHO_SWAP - (1 << 32)), _lsh(0, 32), "t_iocf"] if kind == "ioctl" else []),
            b.insn(0x4F, 0, 8), b.stx_dw(10, 0, -40),                            # cuenta << 32 | árbol
            b.ldx_dw(1, 10, VT_DIROUT), ("jne_imm", 1, 1, "count"),             # un directorio que sale del árbol
            *_vt_dir_note(off, fds, DIR_REFUSED, "dno"), ("ja", "deny"),
            "count",
            *_vt_count_window(off, fds),                                         # [VT_WINF]: su sesión tiene ventana
            *([b.ldx_dw(1, 10, VT_LONLY), ("jne_imm", 1, 0, "lv_only")] if live else []),
            *_vt_total(fds),
            *_vt_cg_key(fds),
            b.call(b.HELPER_KTIME), b.mov_reg(9, 0),                             # r9 = ahora
            b.ld_map_fd(1, fds["vcount"]), b.mov_reg(2, 10), b.add_imm(2, -40), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "fresh"),
            b.mov_reg(7, 0),                                                     # r7 = {inicio, cuenta, la anterior}
            b.st_w(10, -4, 2), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, 0),   # r1 = ventana (ns)
            b.mov_reg(2, 9), b.ldx_dw(3, 7, 0), b.insn(0x1F, 2, 3),              # r2 = ahora - inicio
            ("jgt_reg", 2, 1, "roll"),                                           # ventana pasada: de nuevo
            b.mov_imm(1, 1), b.atomic_add_dw(7, 1, 8), b.ldx_dw(6, 7, 8),       # r6 = cuenta
            b.st_w(10, -4, 1), b.ld_map_fd(1, fds["vstate"]), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.ldx_dw(1, 0, 0),   # r1 = presupuesto
            *_vt_tree_budget(fds),
            ("jgt_reg", 6, 1, "over"), ("ja", "counted"),
            "roll",                                                              # la ventana que acabó, para aprender
            b.ldx_dw(1, 7, 0), b.stx_dw(7, 1, 16), b.ldx_dw(1, 7, 8), b.stx_dw(7, 1, 24),
            b.stx_dw(7, 9, 0), b.st_dw(7, 8, 1), ("ja", "counted"),
            "fresh",
            b.stx_dw(10, 9, VT_CV), b.st_dw(10, VT_CV + 8, 1), b.st_dw(10, VT_CV + 16, 0), b.st_dw(10, VT_CV + 24, 0),
            b.ld_map_fd(1, fds["vcount"]), b.mov_reg(2, 10), b.add_imm(2, -40), b.mov_reg(3, 10),
            b.add_imm(3, VT_CV), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "counted"),
            "over",                                                              # pasado: con ventana, no se frena
            b.ldx_dw(1, 10, VT_WINF), ("jne_imm", 1, 0, "counted"), ("ja", "brake"),
            "counted",                                                           # con permiso: se apunta para el aviso
            *_vt_cg_count(fds),
            *(["lv_only", *_vt_live(off, fds)] if live else []),
            b.ldx_dw(1, 10, VT_DIROUT), ("jne_imm", 1, 2, ok),
            *_vt_dir_note(off, fds, DIR_MOVED, "dmv"), ("ja", ok),
            "brake",
            *(_vt_stop(off, fds) if kind == "mkwrite" else [   # (una escritura por memoria: se detiene, no se niega)
                b.ld_map_fd(1, fds["vbraked"]), b.mov_reg(2, 10), b.add_imm(2, -40), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "bfirst"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "deny"),
                "bfirst", b.st_dw(10, -64, 1),
                b.ld_map_fd(1, fds["vbraked"]), b.mov_reg(2, 10), b.add_imm(2, -40), b.mov_reg(3, 10),
                b.add_imm(3, -64), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]),
            "deny", *([b.mov_imm(0, 0), b.exit_()] if kind == "mkwrite" else
                      kept.refuse([b.mov_imm(0, -b.EPERM)], kept.FILES))]
    if write or truncating:   # contado en esta ventana: la próxima escritura o truncado de ese fichero no cuenta
        out += ["wrote", b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -56),
                b.ld_map_fd(1, fds["vwritten"]), b.mov_reg(2, 10), b.add_imm(2, VT_WK), b.mov_reg(3, 10),
                b.add_imm(3, -56), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]
    out += ["allow", b.mov_imm(0, 0), b.exit_()]
    if live:   # negado por lo vivo: ese fichero ya contó en esta ventana
        out += ["lv_deny", b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -56),
                b.ld_map_fd(1, fds["vwritten"]), b.mov_reg(2, 10), b.add_imm(2, VT_WK), b.mov_reg(3, 10),
                b.add_imm(3, -56), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
                *kept.refuse([b.mov_imm(0, -b.EPERM)], kept.FILES, tag="kv")]
    if live:   # el subprograma del recorrido, después de todo
        out += _vt_live_cb(off, fds)
    return b.assemble(out)


def valuable_dir_findings(e: dict) -> list[dict]:
    """Directorios (o enlaces) de un árbol valioso: los que no salieron (medio, con quién y cómo hacerlo) y los que
    salieron con la ventana de una cuenta (bajo). La persona: la cuenta de Arx de su ventana, o quien entró (loginuid).
    Lo negado se agrupa por persona, por la ventana (abierta en otra sesión, o cerrada) y por hora; pasado el tope de
    VT_DIR_ALERTS_MAX por cuenta, árbol y hora («capped»), en uno."""
    tree, user = str(e.get("tree") or "?"), str(e.get("user") or e.get("uid"))
    person = str(e.get("person") or user)
    hour = int(float(e.get("at") or 0)) // 3600
    out = []
    if int(e.get("refused") or 0) > 0:
        how = tr("a folder or a file of a valuable tree leaves it only with a window of an Arx account: open it with  "
                 "sudo arx protect unlock  from that session and repeat it (it counts as one and is reported)")
        if e.get("window") == "elsewhere":
            how = tr("there is a window open from another session of {person}; it only applies to that one. ",
                     person=person) + how
        elif e.get("window") == "closed":
            how = tr("the window of {person} is closed. ", person=person) + how
        key = (f"valuable_dir_refused|{e.get('uid')}|{tree}|{e.get('loginuid')}|capped|{hour}" if e.get("capped") else
               f"valuable_dir_refused|{e.get('uid')}|{tree}|{e.get('loginuid')}|{e.get('window')}|"
               f"{e.get('window_since')}|{hour}")
        out.append({"sev": "med", "kind": "valuable_dir_refused", "set": "valuable_dir_refused",
                    "item": f"{user}|{tree}",
                    "detail": tr("the kernel did not let {person} (account {user}) move a folder or link a file out of "
                                 "the valuable tree {tree} ({n} times)", person=person, user=user, tree=tree,
                                 n=e.get("refused")),
                    "why": how,
                    "target": {"uid": e.get("uid"), "tree": tree, "loginuid": e.get("loginuid")},
                    "fp_key": key})
    if int(e.get("moved") or 0) > 0:
        out.append({"sev": "low", "kind": "valuable_dir_moved", "set": "valuable_dir_moved", "item": f"{user}|{tree}",
                    "detail": tr("{person} (account {user}) moved or linked {n} folder(s) or file(s) out of the "
                                 "valuable tree {tree} with an Arx window", person=person, user=user, tree=tree,
                                 n=e.get("moved")),
                    "why": tr("for your records: a window opened with an Arx account allowed it"),
                    "target": {"uid": e.get("uid"), "tree": tree, "loginuid": e.get("loginuid")},
                    "fp_key": f"valuable_dir_moved|{e.get('uid')}|{tree}|{e.get('loginuid')}|{hour}"})
    return out


def valuable_tree_moved_finding(e: dict) -> dict:
    """Medio: la ruta de un árbol valioso ya no lleva a su carpeta. Se siguen protegiendo las dos."""
    tree = str(e.get("tree") or "?")
    return {"sev": "med", "kind": "valuable_tree_moved", "set": "valuable_tree_moved", "item": tree,
            "detail": tr("the path of the valuable tree {tree} no longer leads to its folder (renamed, replaced or "
                         "something mounted on top): Arx keeps protecting that folder and what is at the path now",
                         tree=tree),
            "why": tr("if you changed it on purpose, have Arx take only what is at the path now (it asks for your Arx "
                      "account):  sudo arx protect tree-accept {tree}", tree=tree),
            "target": {"tree": tree},
            "fp_key": f"valuable_tree_moved|{tree}|{e.get('key')}"}


def tree_budget_command(tree: str, n: int) -> str:
    return f"sudo arx config tree-budget {tree} {int(n)}"


def suggested_budget(reached, budget) -> int:
    """El presupuesto que se propone fijar para una carga que llegó a `reached`: el doble, como lo aprendido."""
    try:
        return max(int(budget or 0) + 1, min(VT_BUDGET_MAX, 2 * int(reached or 0)))
    except (TypeError, ValueError):
        return VALUABLE_DEFAULTS["budget"]


def start_ticks(pid: int) -> int | None:
    """El comienzo de un proceso en ticks (campo 22 de /proc/<pid>/stat), o None."""
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def resume_stopped(pid: int, birth_ns: int) -> bool:
    """SIGCONT a ESE proceso (por pidfd, comprobado su nacimiento: un pid reutilizado no se toca). True si se mandó."""
    import signal as _signal
    try:
        fd = os.pidfd_open(int(pid))
    except (OSError, AttributeError):
        return False
    try:
        if start_ticks(pid) != int(birth_ns) // NSEC_PER_TICK:
            return False
        _signal.pidfd_send_signal(fd, _signal.SIGCONT)
        return True
    except (OSError, AttributeError):
        return False
    finally:
        os.close(fd)


def valuable_learning_finding(e: dict) -> dict:
    """Mientras un árbol aprende su presupuesto, una ventana de las que no se aprenden, por si es un cifrador: la de una
    cuenta por encima de vbudget.HIGH_X veces el general (alto, con la orden para aceptarla), o cerca del techo, o que se
    disparó respecto a lo que esa cuenta hacía (medio)."""
    from arx.modules import vbudget
    tree, n, ceiling = str(e.get("tree") or "?"), e.get("n"), e.get("ceiling")
    who = tr("all accounts at once") if e.get("uid") is None else tr("account {user}", user=e.get("user") or e.get("uid"))
    why = tr("it may be an encryptor: Arx does not learn from that window. If it was yours, the brake will stop it at "
             "the learned budget; set this tree's budget then with the command its alert gives")
    if e.get("live"):   # lo que tiene proyectado a la vez (vbudget.observe_live)
        cmd = tree_budget_command(tree, suggested_budget(n, e.get("floor")))
        return {"sev": "high", "kind": "valuable_learning_peak", "set": "valuable_learning_peak",
                "item": f"{tree}|{e.get('uid')}|live",
                "detail": tr("while {tree} learns its budget, {who} keeps {n} of its files mapped shared and writable at "
                             "once, more than {x} times the general budget ({floor})", tree=tree, who=who, n=n,
                             x=vbudget.HIGH_X, floor=e.get("floor")),
                "why": tr("one call can write into every file already mapped: Arx learns it only if it lasts an hour. If "
                          "that load is yours, accept it by setting this tree's budget (it asks for your Arx account):"
                          "  {cmd}", cmd=cmd),
                "target": {"tree": tree, "uid": e.get("uid"), "n": n},
                "fp_key": f"valuable_learning_peak|live|{tree}|{e.get('uid')}|{int(float(e.get('at') or 0)) // 3600}"}
    if e.get("why") == "jump":
        detail = tr("while {tree} learns its budget, {who} changed {n} files in one window, more than {x} times what it "
                    "did before ({peak})", tree=tree, who=who, n=n, x=JUMP_FACTOR, peak=e.get("peak"))
    elif e.get("why") == "high":
        detail = tr("while {tree} learns its budget, {who} changed {n} files in one window, more than {x} times the "
                    "general budget ({floor})", tree=tree, who=who, n=n, x=vbudget.HIGH_X, floor=e.get("floor"))
        why = tr("it may be an encryptor: Arx does not learn from that window. If that load is yours, accept it by "
                 "setting this tree's budget (it asks for your Arx account):  {cmd}",
                 cmd=tree_budget_command(tree, suggested_budget(n, e.get("floor"))))
    else:
        detail = tr("while {tree} learns its budget, {who} changed {n} files in one window (the ceiling is {ceiling})",
                    tree=tree, who=who, n=n, ceiling=ceiling)
    return {"sev": "high" if e.get("why") == "high" else "med", "kind": "valuable_learning_peak",
            "set": "valuable_learning_peak", "item": f"{tree}|{e.get('uid')}", "detail": detail, "why": why,
            "target": {"tree": tree, "uid": e.get("uid"), "n": n},
            "fp_key": f"valuable_learning_peak|{tree}|{e.get('uid')}|{int(float(e.get('at') or 0)) // 3600}"}


def valuable_fixed_finding(e: dict) -> dict:
    """Bajo: un árbol terminó de aprender; lo que queda para cada cuenta."""
    tree, budgets = str(e.get("tree") or "?"), e.get("budgets") or {}
    vals = sorted(int(v) for v in budgets.values())
    if e.get("live"):
        return {"sev": "low", "kind": "valuable_budget_fixed", "set": "valuable_budget_fixed", "item": f"{tree}|live",
                "detail": tr("{tree} learned what each account keeps mapped shared and writable at once: {n} account(s) "
                             "between {lo} and {hi} files; any other account, its budget per window", tree=tree,
                             n=len(vals), lo=vals[0] if vals else e.get("floor"),
                             hi=vals[-1] if vals else e.get("floor")),
                "why": tr("for your records: from now on it does not rise by itself; arx doctor shows it") +
                (tr(". {n} account(s) did more and stay at {cap}: if that load is yours, set it (it asks for your Arx "
                    "account):  {cmd}", n=len(e["capped"]), cap=e.get("cap"),
                    cmd=tree_budget_command(tree, max(int(v) for v in e["capped"].values())))
                 if isinstance(e.get("capped"), dict) and e["capped"] else ""),
                "target": {"tree": tree, "budgets": budgets}, "fp_key": f"valuable_budget_fixed|live|{tree}"}
    return {"sev": "low", "kind": "valuable_budget_fixed", "set": "valuable_budget_fixed", "item": tree,
            "detail": tr("{tree} learned its budget: {n} account(s) between {lo} and {hi} files per window; any other "
                         "account, {floor}", tree=tree, n=len(vals), lo=vals[0] if vals else e.get("floor"),
                         hi=vals[-1] if vals else e.get("floor"), floor=e.get("floor")),
            "why": tr("for your records: from now on it does not rise by itself; arx doctor shows it") +
            (tr(". {n} account(s) did more and stay at {cap}: if that load is yours, set it (it asks for your Arx "
                "account):  {cmd}", n=len(e["capped"]), cap=e.get("cap"),
                cmd=tree_budget_command(tree, max(int(v) for v in e["capped"].values())))
             if isinstance(e.get("capped"), dict) and e["capped"] else ""),
            "target": {"tree": tree, "budgets": budgets}, "fp_key": f"valuable_budget_fixed|{tree}"}


def valuable_window_used_finding(e: dict) -> dict:
    """Bajo: lo que tocó en un árbol valioso la sesión de una ventana de cuenta, al cerrarse."""
    tree, person = str(e.get("tree") or "?"), str(e.get("account") or e.get("loginuid") or "?")
    return {"sev": "low", "kind": "valuable_window_used", "set": "valuable_window_used", "item": f"{person}|{tree}",
            "detail": tr("with the window of {person} open, its session changed {n} files of {tree}", person=person,
                         n=e.get("n"), tree=tree),
            "why": tr("for your records: an Arx account window lifts the budget for its session"),
            "target": {"tree": tree, "account": e.get("account"), "n": e.get("n")},
            "fp_key": f"valuable_window_used|{person}|{tree}|{e.get('since')}"}


def valuable_stopped_finding(e: dict) -> dict:
    """Alto: lo que hizo el freno con quien escribía por una proyección compartida pasado su presupuesto (sig): lo detuvo
    (SIGSTOP; el gate lo reanuda al acabar la ventana) o lo terminó (SIGKILL: siguió escribiendo una vez detenido, o lo
    estaban depurando). Lo escrito, escrito: no se dice negado. El proceso, con su pid y desde cuándo corre (un pid
    reutilizado es otro). Lo primero que se dice es cómo subir el presupuesto del árbol."""
    tree, user = str(e.get("tree") or "?"), str(e.get("user") or e.get("uid"))
    pid, comm, sig = e.get("pid"), str(e.get("comm") or "?"), int(e.get("sig") or 0)
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(e["started"]))) if e.get("started") else "?"
    budget, window = e.get("budget"), e.get("window_s")
    cmd = tree_budget_command(tree, suggested_budget(budget, budget))
    if sig == SIGKILL:
        detail = tr("Arx ended process {comm} (pid {pid}, running since {since}) of account {user}: it kept writing "
                    "files of {tree} through a shared mapping past its budget ({budget} in {window} s) once stopped, "
                    "or while being debugged", comm=comm, pid=pid, since=since, user=user, tree=tree, budget=budget,
                    window=window)
        why = tr("if it was yours, raise this tree's budget (it asks for your Arx account):  {cmd}  and start it "
                 "again; or start it from a session with an Arx account window open (sudo arx protect unlock), which "
                 "is not braked", cmd=cmd)
    else:
        detail = tr("Arx stopped process {comm} (pid {pid}, running since {since}) of account {user}: it was writing "
                    "files of {tree} through a shared mapping past its budget ({budget} in {window} s). Arx resumes it "
                    "when the window ends", comm=comm, pid=pid, since=since, user=user, tree=tree, budget=budget,
                    window=window)
        why = tr("if it is yours, raise this tree's budget (it asks for your Arx account):  {cmd} ; to resume it now, "
                 "from a session with an Arx account window open (sudo arx protect unlock):  kill -CONT {pid}",
                 cmd=cmd, pid=pid)
    return {"sev": "high", "kind": "valuable_stopped", "set": "valuable_stopped", "item": f"{user}|{tree}|{pid}",
            "detail": detail, "why": why,
            "target": {"uid": e.get("uid"), "tree": tree, "pid": pid, "comm": comm, "sig": sig,
                       "snapshot": e.get("snapshot")},
            "fp_key": f"valuable_stopped|{e.get('uid')}|{tree}|{pid}|{e.get('birth')}"}


def valuable_unresolved_finding(e: dict) -> dict:
    """Medio: una carpeta de antes de un árbol valioso, en btrfs, recordada sin su subvolumen: no se protege (valdría en
    todos los subvolúmenes del disco)."""
    tree = str(e.get("tree") or "?")
    return {"sev": "med", "kind": "valuable_tree_unresolved", "set": "valuable_tree_unresolved", "item": tree,
            "detail": tr("the folder that {tree} protected before (on btrfs) is no longer protected: Arx does not know "
                         "its subvolume, and without it the brake would count files of every subvolume of that disk",
                         tree=tree),
            "why": tr("the tree keeps protecting what its path leads to now. If the folder was replaced or rolled back "
                      "and it was not you, look at it; to stop this alert, have the tree take what is at its path now "
                      "(it asks for your Arx account):  sudo arx protect tree-accept {tree}", tree=tree),
            "target": {"tree": tree, "key": e.get("key")}, "fp_key": f"valuable_tree_unresolved|{tree}|{e.get('key')}"}


def valuable_btrfs_blind_finding(e: dict) -> dict:
    """Medio: árboles valiosos en btrfs sin la descripción de btrfs del núcleo (BTF): el freno no distingue su
    subvolumen de los demás del disco."""
    trees = [str(t) for t in (e.get("trees") or [])][:8]
    return {"sev": "med", "kind": "valuable_btrfs_blind", "set": "valuable_btrfs_blind", "item": ",".join(trees),
            "detail": tr("this kernel does not describe btrfs to Arx (no BTF for it): for {trees}, files of the other "
                         "subvolumes of the same disk count as files of the tree", trees=", ".join(trees)),
            "why": tr("their brake may refuse or stop work of other subvolumes. Load the btrfs module with its BTF (a "
                      "kernel of your distribution has it) or give each of those trees its own disk; arx doctor shows "
                      "it"),
            "target": {"trees": trees}, "fp_key": f"valuable_btrfs_blind|{','.join(trees)}"}


def _live_who(e: dict) -> str:
    if int(e.get("who") or 0) >= VT_ID_CTR:
        return tr("a container ({id}, uid {uid})", id=_ctr_name(e["who"]), uid=e.get("uid"))
    acct = int(e.get("account") if e.get("account") is not None else e.get("uid") or 0)
    if acct & 0xFFFFFFFF >= VT_WHO_CTR and acct != WHO_SWAP:
        return tr("a container (uid {uid})", uid=e.get("uid"))
    return str(e.get("user") or e.get("uid"))


def valuable_live_over_finding(e: dict) -> dict:
    """Alto: lo proyectado con escritura de una cuenta en un árbol, que el núcleo no vio hacerse (de antes del gate o del
    árbol, o movido dentro), pasa de su presupuesto: lo que sobra no cuenta como suyo y su siguiente proyección se niega."""
    tree, who = str(e.get("tree") or "?"), _live_who(e)
    ident = f"{e.get('who') or e.get('account')}|{tree}|{e.get('since')}"
    if e.get("learning"):   # medio: aún no se niega nada
        return {"sev": "med", "kind": "valuable_live_over", "set": "valuable_live_over", "item": f"{who}|{tree}",
                "detail": tr("{who} has {n} files of {tree} mapped shared and writable, more than its budget ({budget}): "
                             "Arx is still learning what each account keeps mapped there, and refuses none of it yet",
                             who=who, n=e.get("n"), tree=tree, budget=e.get("budget")),
                "why": tr("if it is not yours, look at what that account runs; if it is, nothing to do: Arx learns it "
                          "while it lasts, or set this tree's budget (it asks for your Arx account):  {cmd}",
                          cmd=tree_budget_command(tree, suggested_budget(e.get("n"), e.get("budget")))),
                "target": {"tree": tree, "uid": e.get("uid"), "n": e.get("n")},
                "fp_key": f"valuable_live_over|{ident}|learning"}
    return {"sev": "high", "kind": "valuable_live_over", "set": "valuable_live_over", "item": f"{who}|{tree}",
            "detail": tr("{who} has {n} files of {tree} mapped shared and writable, more than its budget ({budget}): "
                         "its next new mapping there is refused", who=who, n=e.get("n"), tree=tree,
                         budget=e.get("budget")),
            "why": tr("one call can write into every file already mapped; if it is yours, set this tree's budget (it "
                      "asks for your Arx account):  {cmd}", cmd=tree_budget_command(tree, suggested_budget(
                          e.get("n"), e.get("budget")))),
            "target": {"tree": tree, "uid": e.get("uid"), "n": e.get("n")},
            "fp_key": f"valuable_live_over|{ident}"}


def valuable_reserve_full_finding(e: dict) -> dict:
    """Alto: la reserva común de un árbol (lo que pasa del mínimo de cada cuenta sin presupuesto aprendido) está llena:
    lo que saldría de ella se niega a todas (su mínimo, no); las cuentas, por lo que llevan, la que más primero."""
    tree = str(e.get("tree") or "?")
    accts = e.get("accounts") or []
    listing = ", ".join(f"{_live_who({**a, 'user': _user_name(a.get('uid'))})}: {a.get('above')}" for a in accts[:8])
    return {"sev": "high", "kind": "valuable_reserve_full", "set": "valuable_reserve_full", "item": tree,
            "detail": tr("the shared reserve of {tree} ({reserve} mappings) is full; above their minimum: {listing}",
                         tree=tree, reserve=e.get("reserve"), listing=listing),
            "why": tr("past their minimum, new mappings there are refused to every account until some are undone; if it "
                      "is a load of yours, set this tree's budget (it asks for your Arx account):  {cmd}", cmd=tree_budget_command(
                          tree, suggested_budget(sum(int(a.get("n") or 0) for a in accts), e.get("reserve")))),
            "target": {"tree": tree, "accounts": accts[:16]},
            "fp_key": f"valuable_reserve_full|{tree}|{e.get('since')}"}


def valuable_live_unanswered_finding(e: dict) -> dict:
    """Medio: la pasada de lo proyectado no pudo leer /proc/PID/maps de unos procesos a tiempo (retienen su mmap_lock:
    un fallo de página sobre un FUSE que no contesta, por ejemplo). Se saltan; lo suyo lo sigue contando el núcleo."""
    pids = [int(p) for p in (e.get("pids") or [])][:16]
    return {"sev": "med", "kind": "valuable_live_unanswered", "set": "valuable_live_unanswered", "item": "vlive",
            "detail": tr("{n} processes did not let Arx read what they have mapped in time ({pids})", n=e.get("n"),
                         pids=", ".join(str(p) for p in pids)),
            "why": tr("a process that holds its memory map that long is waiting on something that does not answer (a FUSE "
                      "mount, for example); look at it (cat /proc/PID/stack, as root) and at whose it is"),
            "target": {"pids": pids, "n": e.get("n")},
            "fp_key": f"valuable_live_unanswered|{e.get('since')}"}


def valuable_live_stranger_finding(e: dict) -> dict:
    """Medio: un uid que no existe en el host ni es de un contenedor conocido tiene más proyecciones vivas que el mínimo
    de una cuenta (en un servidor normal no pasa)."""
    tree = str(e.get("tree") or "?")
    return {"sev": "med", "kind": "valuable_live_stranger", "set": "valuable_live_stranger",
            "item": f"{e.get('uid')}|{tree}",
            "detail": tr("uid {uid}, which is not an account of this server nor of a known container, has {n} files of "
                         "{tree} mapped shared and writable", uid=e.get("uid"), n=e.get("n"), tree=tree),
            "why": tr("look at what runs with that uid (ps -u {uid}); a program that changes its uid to look like many "
                      "accounts does this", uid=e.get("uid")),
            "target": {"tree": tree, "uid": e.get("uid"), "n": e.get("n")},
            "fp_key": f"valuable_live_stranger|{e.get('uid')}|{tree}|{e.get('since')}"}


def _user_name(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, TypeError, ValueError):
        return None


def valuable_released_finding(e: dict) -> dict:
    """Medio: la carpeta de antes de un árbol valioso deja de protegerse (lo aceptó una cuenta con su orden)."""
    tree = str(e.get("tree") or "?")
    return {"sev": "med", "kind": "valuable_tree_released", "set": "valuable_tree_released", "item": tree,
            "detail": tr("the folder that {tree} protected before is no longer protected: {account} had the tree take "
                         "what its path leads to now", tree=tree, account=e.get("account") or "?"),
            "why": tr("for your records: only that account's command does it; if it was not you, put the folder back "
                      "under the tree's path"),
            "target": {"tree": tree, "key": e.get("key")}, "fp_key": f"valuable_tree_released|{tree}|{e.get('key')}"}


def valuable_finding(e: dict) -> dict:
    """El hallazgo (alto) de un freno de árbol valioso: lo que llegó a hacer y la orden para fijar el del árbol."""
    tree, user = str(e.get("tree") or "?"), str(e.get("user") or e.get("uid"))
    reached = e.get("reached") or (int(e.get("budget") or 0) + int(e.get("n") or 0))
    return {"sev": "high", "kind": "valuable_brake", "set": "valuable_brake", "item": f"{user}|{tree}",
            "detail": tr("the kernel braked account {user} in {tree}: it reached {reached} files deleted, renamed, "
                         "truncated or written in {window} s and its budget there is {budget} ({n} refused)",
                         user=user, tree=tree, reached=reached, budget=e.get("budget"), window=e.get("window_s"),
                         n=e.get("n")),
            "why": tr("a wiper or a ransomware empties a valuable folder file after file; the brake lets it do at most "
                      "that many per window while you look. If it is a load of yours, set this tree's budget (it asks "
                      "for your Arx account):  {cmd}  ; or do it from a session with an Arx account window open "
                      "(sudo arx protect unlock), which is not braked",
                      cmd=tree_budget_command(tree, suggested_budget(reached, e.get("budget")))),
            "target": {"uid": e.get("uid"), "tree": tree, "snapshot": e.get("snapshot")},
            "fp_key": f"valuable_brake|{e.get('uid')}|{tree}"}


class ValuableBrake:
    """Los mapas y los programas del freno de árboles valiosos (los carga KernelCover si hay árboles)."""

    def __init__(self, off: dict, arxid_fd: int, exempt_fd: int | None = None):
        from arx.modules import kguard
        self.fds: list[int] = []
        self.named: dict[str, int] = {}          # los enlaces que siguen puestos sin el gate (kept), por su gancho
        self.loaded: dict[str, bool] = {}
        self.why: dict[str, str] = {}
        self.trees: dict[str, int] = {}
        self.seen: dict[bytes, int] = {}
        try:
            self.vtrees = self._map(16, 8, VT_TREES_MAX, b"arx_vt_trees")   # {árbol, su subvolumen de btrfs}
            self.vstate = self._map(4, 8, 4, b"arx_vt_state", b.BPF_MAP_TYPE_ARRAY)
            self.vcount = self._map(8, 32, 4096, b"arx_vt_count", 9)
            self.vbraked = self._map(8, 8, 1024, b"arx_vt_braked", 9)
            self.vcreated = self._map(16, 8, VT_CREATED_MAX, b"arx_vt_created", 9)   # LRU
            self.vwritten = self._map(16, 8, VT_WRITTEN_MAX, b"arx_vt_written", 9)   # LRU
            self.vdir = self._map(16, 16, 1024, b"arx_vt_dir", 9)
            self.vwin = self._map(8, 8, VT_WINDOWS_MAX, b"arx_vt_win")
            self.vout = self._map(24, 8, VT_OUT_MAX, b"arx_vt_out", 9)              # LRU, aparte de lo contado
            self.vcquota = self._map(8, 16, 4096, b"arx_vt_cquota", 9)
            self.vsb = self._map(4, 4, VT_TREES_MAX, b"arx_vt_sb")
            self.vanc = self._map(16, 8, VT_ANC_MAX, b"arx_vt_anc")
            self.vtsub = self._map(16, 8, VT_TREES_MAX * 8, b"arx_vt_tsub")    # {ino, s_dev | subvolumen << 32}
            self.vansub = self._map(16, 8, VT_ANC_MAX, b"arx_vt_asub")
            self.vstop = self._map(8, VT_STOP_VALUE, VT_STOP_MAX, b"arx_vt_stop", 9)  # LRU
            self.vstopped = self._map(4, 16, VT_STOP_MAX, b"arx_vt_stopped", 9)       # LRU
            self.vcgc = self._map(16, 16, 8192, b"arx_vt_cgc", 9)                     # LRU
            self.vcgdeep = self._map(8, 4, 1024, b"arx_vt_cgdeep")     # cgroups que agrupan pods: el nivel que cuenta
            self.vself = self._map(4, 16, 1, b"arx_vt_self", b.BPF_MAP_TYPE_ARRAY)
            self.vtbudget = self._map(4, 8, VT_TREES_MAX + 1, b"arx_vt_budget", b.BPF_MAP_TYPE_ARRAY)
            self.vabudget = self._map(8, 8, VT_ACTORS_MAX, b"arx_vt_abudget")
            self.vtotal = self._map(4, 32, VT_TREES_MAX + 1, b"arx_vt_total", b.BPF_MAP_TYPE_ARRAY)
            self.vwinused = self._map(16, 8, 1024, b"arx_vt_winused", 9)               # LRU
            # ktrees-map: las proyecciones compartidas con escritura vivas, sin echar ninguna (lleno: se niega)
            self.vlive = self._map(24, 16, VT_LIVE_MAX, b"arx_vt_live", b.BPF_MAP_TYPE_HASH, BPF_F_NO_PREALLOC)
            self.vlivecnt = self._map(8, 8, VT_LIVE_CNT_MAX, b"arx_vt_livecnt")
            self.vtlcap = self._map(4, 8, VT_TREES_MAX + 1, b"arx_vt_lcap", b.BPF_MAP_TYPE_ARRAY)
            self.vhostuid = self._map(4, 4, VT_HOSTUID_MAX, b"arx_vt_hostuid", b.BPF_MAP_TYPE_HASH,
                                      BPF_F_NO_PREALLOC)                              # los uid del host (G)
            self.vctr = self._map(8, 4, VT_CTR_MAX, b"arx_vt_ctr", b.BPF_MAP_TYPE_HASH,
                                  BPF_F_NO_PREALLOC)                                  # cgroup de un contenedor → hueco
            self.vliveflag = self._map(8, 8, VT_LIVE_CNT_MAX, b"arx_vt_lflag")       # la que más lleva; por encima
            self.vlbudget = self._map(8, 8, VT_ACTORS_MAX, b"arx_vt_lbudget")        # lo aprendido de lo vivo
            self.vllearn = self._map(4, 8, VT_TREES_MAX + 1, b"arx_vt_llearn", b.BPF_MAP_TYPE_ARRAY)
            self.vlscan = self._map(8, 8, VT_LIVE_CNT_MAX, b"arx_vt_lscan", 9)       # LRU: el último no tras recorrer
            fds = {"vtrees": self.vtrees, "vstate": self.vstate, "vcount": self.vcount, "vbraked": self.vbraked,
                   "vcreated": self.vcreated, "vwritten": self.vwritten, "vdir": self.vdir, "vwin": self.vwin,
                   "vout": self.vout, "vcquota": self.vcquota, "vsb": self.vsb, "vanc": self.vanc, "vstop": self.vstop,
                   "vtbudget": self.vtbudget, "vabudget": self.vabudget, "vtotal": self.vtotal,
                   "vwinused": self.vwinused, "vstopped": self.vstopped, "vcgc": self.vcgc, "vcgdeep": self.vcgdeep,
                   "vtsub": self.vtsub, "vansub": self.vansub, "vlive": self.vlive, "vlivecnt": self.vlivecnt,
                   "vtlcap": self.vtlcap, "vhostuid": self.vhostuid, "vctr": self.vctr,
                   "vliveflag": self.vliveflag, "vlbudget": self.vlbudget, "vllearn": self.vllearn,
                   "vlscan": self.vlscan,
                   "vself": self.vself, "arxid": arxid_fd,
                   **({"exempt": exempt_fd} if exempt_fd is not None else {})}
            ready = self._load_live(off, fds)
            for name, (func, kind, arg) in valuable_hooks().items():
                tid = (off.get("func_ids") or {}).get(func)
                if tid is None:
                    if name != "vt_ioctl32":   # (sin él, los de 32 bits pasan por file_ioctl)
                        self.why[name] = tr("this kernel has no {h} hook", h=func.removeprefix("bpf_lsm_"))
                    continue
                try:
                    fd = ready.pop(name) if name in ready else self._prog_load(name, kind, arg, off, fds, tid)
                    if isinstance(fd, b.BpfError):
                        raise fd
                    self.fds.append(fd)
                    self.fds.append(b.attach(fd))
                    self.named[name] = self.fds[-1]
                    self.loaded[name] = True
                except b.BpfError as e:
                    self.why[name] = str(e)[:200]
            if not self.loaded.get("vt_unlink"):
                raise b.BpfError(0, self.why.get("vt_unlink", "?"))
            self._load_mkdir(off, fds)
            self._load_mkwrite(off, fds)
            self._load_guards(off, fds)
        except BaseException:
            self.close()
            raise
        self._sb_dev = kguard.sb_dev
        self.windows: dict[bytes, int] = {}
        self.dir_seen: dict[bytes, tuple[int, int]] = {}
        # lo vivo lo cuenta el núcleo al proyectar, y avisa de lo que entra movido en un árbol: la pasada, por sucesos
        self.live_kernel = _vt_live_ready(off, fds) and any(
            self.loaded.get(n) and n not in self.__dict__.get("live_why", {}) for n in ("vt_mmap", "vt_mprotect"))
        self.live_moves = bool(all(self.loaded.get(n) for n, h in valuable_hooks().items() if h[1] == "rename") and _vt_moved_in(off, fds, 1, 3) and
                               "moves" not in self.__dict__.get("live_less", {}))
        self.subvol_ready = _vt_subvol_ready(off)   # sin el BTF de btrfs, un subvolumen vale en todo el disco

    def set_cgdeep(self, levels: dict) -> None:
        """{id de cgroup de nivel 2: el nivel que cuenta debajo} (los que agrupan pods de Kubernetes: pod_levels)."""
        if getattr(self, "vcgdeep", None) is None:
            return
        want = {struct.pack("<Q", int(cg)): struct.pack("<I", int(lv)) for cg, lv in list(levels.items())[:1024]}
        for k in list(b.map_items(self.vcgdeep, 8, 4, limit=1024)):
            if k not in want:
                b.map_delete(self.vcgdeep, k)
        for k, v in want.items():
            b.map_update(self.vcgdeep, k, v)

    def _load_live(self, off: dict, fds: dict) -> dict:
        """{nombre: fd o BpfError} de los dos programas que cuentan lo vivo. Los dos dicen la misma cuenta: si alguno no
        carga con el dueño del espacio de usuarios (un bucle sobre los espacios), los dos sin él, y cada uid cuenta por el
        suyo (`live_owner`, también para la pasada de /proc; `live_less` dice por qué)."""
        self.live_owner, self.live_less = False, {}
        hooks = [(n, *VALUABLE_HOOKS[n], (off.get("func_ids") or {}).get(VALUABLE_HOOKS[n][0]))
                 for n in ("vt_mmap", "vt_mprotect")]
        if not _vt_live_ready(off, fds):
            return {}
        out: dict = {}
        for o in ([off] if _vt_userns_ready(off) else []) + [{**off, "cred_user_ns": None}]:
            for name, _func, kind, arg, tid in hooks:
                if tid is not None:
                    try:
                        out[name] = self._prog_load(name, kind, arg, o, fds, tid)
                    except b.BpfError as e:
                        out[name] = e
            self.live_owner, why = _vt_userns_ready(o), self.__dict__.get("live_why") or {}
            if not self.live_owner or not why or not live_supported():
                break
            self.live_less["owner"] = next(iter(why.values()))
            for fd in out.values():
                if isinstance(fd, int):
                    self._drop_fd(fd)
            self.live_why, self.plain = {}, {}
        return out

    @staticmethod
    def _drop_fd(fd: int) -> None:
        with contextlib.suppress(OSError):
            os.close(fd)

    def _prog_load(self, name: str, kind: str, arg: int, off: dict, fds: dict, tid: int, *how) -> int:
        """Carga un programa. Si con la lectura de los ficheros de respaldo (un kfunc) no carga, sin ella: lo demás
        sigue igual (queda en `plain`). Y un movimiento, sin mirar si lo que entra en un árbol tiene algo proyectado: la
        pasada de /proc, entonces, va por reloj (`live_less`)."""
        label = f"arx_{name}"[:15].encode()
        extra = (0, *how) if how else ()
        try:
            return b.prog_load(valuable_program(off, fds, kind, arg), tid, label, *extra)[0]
        except b.BpfError as e:
            first = e
        if kind in ("mprotect", "mkwrite") and _vt_backing_ready(off, fds):
            try:
                fd = b.prog_load(valuable_program({**off, "kf_rdonly_cast": None}, fds, kind, arg), tid, label,
                                 *extra, variant=b"plain")[0]
                self.__dict__.setdefault("plain", {})[name] = str(first)[:200]
                return fd
            except b.BpfError:
                off = {**off, "kf_rdonly_cast": None}
                self.__dict__.setdefault("plain", {})[name] = str(first)[:200]
        if kind in ("mmap", "mprotect") and _vt_live_ready(off, fds):
            # ktrees-map: sin bpf_for_each_map_elem (< 5.13) o sin lo que pide, la proyección cuenta como hoy (una vez
            # por fichero y ventana) y doctor lo dice
            fd = b.prog_load(valuable_program({**off, "mmap_writable": None}, fds, kind, arg), tid, label, *extra,
                             variant=b"nolive")[0]
            self.__dict__.setdefault("live_why", {})[name] = str(first)[:200]
            return fd
        if kind == "rename" and _vt_moved_in(off, fds, 1, 3):
            fd = b.prog_load(valuable_program({**off, "mmap_writable": None}, fds, kind, arg), tid, label, *extra,
                             variant=b"nomoved")[0]
            self.__dict__.setdefault("live_less", {})["moves"] = str(first)[:200]
            return fd
        raise first

    def _load_tracing(self, name: str, func: str, kind: str, attach_type: int, off: dict, fds: dict,
                      without: str) -> None:
        tid = (off.get("func_ids") or {}).get(func)
        try:
            if tid is None:
                raise b.BpfError(0, tr("this kernel has no {h} hook", h=func))
            fd = self._prog_load(name, kind, 0, off, fds, tid, b.BPF_PROG_TYPE_TRACING, attach_type)
            self.fds.append(fd)
            self.fds.append(b.attach(fd))
            if kind != "mkwrite":              # ese detiene a quien escribe: solo con el gate, que lo reanuda
                self.named[name] = self.fds[-1]
            else:
                self.waker = self.fds[-1]
            self.loaded[name] = True
        except b.BpfError as e:
            self.why[name] = f"{without} ({str(e)[:160]})"

    def _load_mkdir(self, off: dict, fds: dict) -> None:
        """Los directorios nuevos, en un fexit de vfs_mkdir (no hay gancho LSM con el inodo creado)."""
        self._load_tracing("vt_mkdir", "vfs_mkdir", "mkdir", b.BPF_TRACE_FEXIT, off, fds,
                           tr("the fexit on vfs_mkdir did not load"))

    def _load_mkwrite(self, off: dict, fds: dict) -> None:
        """La primera escritura en una página limpia de una proyección compartida (fentry de do_page_mkwrite): cuenta
        como escribir, también en una proyección hecha antes; pasado el presupuesto, detiene a quien escribe (vstop)."""
        self._load_tracing("vt_mkwrite", "do_page_mkwrite", "mkwrite", b.BPF_TRACE_FENTRY, off, fds,
                           tr("the fentry on do_page_mkwrite did not load"))

    def _load_guards(self, off: dict, fds: dict) -> None:
        """Lo que el freno detuvo no lo reanuda nadie antes de tiempo: task_kill (SIGCONT) y ptrace_access_check."""
        for name, func, kind in (("vt_kill", "bpf_lsm_task_kill", "kill"),
                                 ("vt_ptrace", "bpf_lsm_ptrace_access_check", "ptrace")):
            tid = (off.get("func_ids") or {}).get(func)
            if tid is None or any(off.get(k) is None for k in ("tgid", "group_leader", "start_boottime")):
                self.why[name] = tr("this kernel has no {h} hook", h=func.removeprefix("bpf_lsm_"))
                continue
            try:
                fd, _log = b.prog_load(valuable_guard_program(off, fds, kind), tid, f"arx_{name}"[:15].encode())
                self.fds.append(fd)
                self.fds.append(b.attach(fd))
                self.named[name] = self.fds[-1]
                self.loaded[name] = True
            except b.BpfError as e:
                self.why[name] = str(e)[:200]

    def set_self(self, tgid: int, start_ticks: int) -> None:
        """El gate (su tgid y su nacimiento en ticks, como /proc/<pid>/stat): el único que reanuda lo detenido antes
        de tiempo."""
        if getattr(self, "vself", None) is not None:
            b.map_update(self.vself, struct.pack("<I", 0), struct.pack("<QQ", int(tgid), int(start_ticks)))

    def set_windows(self, windows) -> None:
        """Las ventanas de Arx abiertas con una cuenta: [(loginuid, sesión de auditoría, hasta, en tiempo real)]."""
        want = {}
        now, mono = time.time(), time.monotonic_ns()
        for lu, ses, until in list(windows)[:VT_WINDOWS_MAX]:
            if until > now:
                want[struct.pack("<II", int(lu) & 0xFFFFFFFF, int(ses) & 0xFFFFFFFF)] = \
                    mono + int((until - now) * 1_000_000_000)
        for k in [k for k in self.windows if k not in want]:
            b.map_delete(self.vwin, k)
        for k, v in want.items():
            if self.windows.get(k) != v:
                b.map_update(self.vwin, k, struct.pack("<Q", v))
        self.windows = want

    def dir_attempts(self) -> list[dict]:
        """[{uid, tree, loginuid, refused, moved}]: directorios (o enlaces) que no salieron de un árbol y los que salieron
        con una ventana, por cuenta, árbol y la persona que entró (loginuid; None sin él)."""
        names = {i: t for t, i in self.trees.items()}
        out = []
        items = b.map_items(self.vdir, 16, 16, limit=1024)
        for k in [k for k in self.dir_seen if k not in items]:
            self.dir_seen.pop(k, None)
        for k, v in items.items():
            refused, moved = struct.unpack("<QQ", v)
            old_r, old_m = self.dir_seen.get(k, (0, 0))
            if refused < old_r or moved < old_m:   # salió del LRU y volvió: todo es nuevo
                old_r, old_m = 0, 0
            if refused <= old_r and moved <= old_m:
                continue
            self.dir_seen[k] = (refused, moved)
            key, lu, _pad = struct.unpack("<QII", k)
            out.append({"uid": key >> 32, "tree": names.get(key & 0xFFFFFFFF, "?"),
                        "loginuid": None if lu == 0xFFFFFFFF else lu,
                        "refused": refused - old_r, "moved": moved - old_m})
        return out

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH, flags: int = 0) -> int:
        fd = b.map_create(k, v, n, name, kind, flags)
        self.fds.append(fd)
        return fd

    def set(self, trees, budget: int, window_s: int, accept=False, mountinfo: str | None = None,
            budgets: dict | None = None, actor_budgets: dict | None = None, names: dict | None = None,
            roots: dict | None = None, pool_caps: dict | None = None, live_budgets: dict | None = None,
            live_learning=(), live_watch: bool = False) -> dict:
        """Pone los árboles y el presupuesto. `pool_caps`: {árbol: las proyecciones vivas que caben, juntas, de las
        cuentas sin presupuesto aprendido} (vtlcap). De lo vivo: `live_budgets`, {(árbol, cuenta): lo aprendido} (de un
        contenedor, su identidad estable; al mapa va con el hueco que tenga ahora); `live_learning`, los árboles que aún
        lo aprenden (se avisa y no se niega); `live_watch`, que hacen falta muestras (LIVE_LEARN_S). Devuelve {ruta: id}. Un árbol es la carpeta que su ruta daba, recordada por
        el nombre que se le dio (`names`: {ruta real: la de la configuración}): si la ruta deja de llevar a ella
        (renombrada, sustituida, un enlace cambiado, un montaje encima, un disco desmontado), se siguen protegiendo las
        dos y queda en `lost` para el aviso. Solo `accept` (los nombres que una cuenta aceptó con su orden; True: todos)
        suelta la de antes, y lo soltado queda en `released`. `roots`: lo de antes ({nombre: [clave con su subvolumen,
        24 bytes en hex]}), para un gate que empieza; una de un btrfs sin su subvolumen no se carga (valdría en todo el
        disco): se vuelve a tomar si es la de la ruta y, si no, queda en `unresolved` para el aviso. Sus carpetas de encima
        van a vanc: moverlas es sacar el árbol."""
        names = names or {}
        known = getattr(self, "roots", None) or {}   # {nombre: {carpeta: (ino, s_dev) y su subvolumen, 24 bytes}}
        unknown_sub: dict[str, set] = {}
        for name, hexes in (roots or {}).items():   # lo que recordaba el estado sellado, si este freno no lo sabe
            if name in known:
                continue
            keys = set()
            for h in hexes:
                try:
                    raw = bytes.fromhex(h) if isinstance(h, str) and len(h) in (32, 48) else None
                except ValueError:
                    raw = None
                if raw is None:
                    continue
                keys.add(raw)
                if len(raw) == 16:
                    unknown_sub.setdefault(name, set()).add(raw)
            known = {**known, name: keys}
        btrfs_devs = _btrfs_devs(mountinfo) if unknown_sub else set()
        unresolved: list[tuple[str, bytes]] = []
        want: dict[bytes, tuple[str, int]] = {}   # {carpeta (24 bytes): (árbol, id)}
        lost: dict[str, bytes] = {}
        kept: dict[str, set] = {}
        released: list[tuple[str, bytes]] = []
        for i, t in enumerate(list(trees)[:VT_TREES_MAX], 1):
            name = names.get(t, t)
            cur = None
            try:
                st = os.stat(t)
                dev = self._sb_dev(t)
                if dev is not None and stat.S_ISDIR(st.st_mode):
                    cur = struct.pack("<QQQ", st.st_ino, dev, subvol_dev(t, st))
            except OSError:
                pass
            keys = {cur} if cur else set()
            took = accept is True or name in (accept if isinstance(accept, (set, frozenset, list, tuple)) else ())
            for k in known.get(name, set()):
                if len(k) == 16:   # de antes, sin su subvolumen
                    if struct.unpack("<QQ", k)[1] in btrfs_devs:
                        if cur is None or cur[:16] != k:
                            unresolved.append((t, k))   # de btrfs: no se carga (valdría en todo el disco)
                        continue
                    k = k + bytes(8)
                if k == cur:
                    continue
                if took and cur is not None:
                    released.append((t, k))
                    continue
                keys.add(k)
                lost[t] = k
            kept[name] = keys
            for k in keys:
                want[k] = (t, i)
        self.roots, self.lost, self.released, self.unresolved = kept, lost, released, unresolved
        ready = getattr(self, "subvol_ready", True)   # (el BTF de btrfs: sin él, un subvolumen vale en todo el disco)
        self.btrfs_blind = sorted({t for k, (t, _i) in want.items() if k[16:] != bytes(8)}) if not ready else []
        self._put_keyed(self.vtrees, getattr(self, "vtsub", None), {k: i for k, (_t, i) in want.items()},
                        VT_TREES_MAX, VT_TREES_MAX * 8)
        b.map_update(self.vstate, struct.pack("<I", 1), struct.pack("<Q", int(budget)))
        b.map_update(self.vstate, struct.pack("<I", 2), struct.pack("<Q", int(window_s) * 1_000_000_000))
        sbs: dict = {}
        for k, (t, i) in want.items():   # el sistema de ficheros de cada árbol (para lo suelto o muy hondo): el de menos
            dev = struct.unpack_from("<QQ", k)[1] & 0xFFFFFFFF
            cap = int((budgets or {}).get(t) or budget)
            if dev not in sbs or cap < sbs[dev][1]:
                sbs[dev] = (i, cap)
        sbs = {dev: i for dev, (i, _cap) in sbs.items()}
        for k in list(b.map_items(self.vsb, 4, 4, limit=VT_TREES_MAX)):
            if struct.unpack("<I", k)[0] not in sbs:
                b.map_delete(self.vsb, k)
        for dev, i in sbs.items():
            b.map_update(self.vsb, struct.pack("<I", dev), struct.pack("<I", i))
        anc: dict[bytes, int] = {}
        for i, t in enumerate(list(trees)[:VT_TREES_MAX], 1):   # las carpetas de encima de cada árbol, con /
            up = os.path.dirname(t.rstrip("/") or "/") if t.rstrip("/") else ""
            while up:
                try:
                    st, dev = os.stat(up), self._sb_dev(up)
                except OSError:
                    break
                if dev is not None:
                    anc.setdefault(struct.pack("<QQQ", st.st_ino, dev, subvol_dev(up, st)), i)
                up = "" if up == "/" else os.path.dirname(up)
        self._put_keyed(self.vanc, getattr(self, "vansub", None), dict(list(anc.items())[:VT_ANC_MAX]), VT_ANC_MAX,
                        VT_ANC_MAX)
        b.map_update(self.vstate, struct.pack("<I", 0), struct.pack("<Q", len(want)))
        own = {t: int(n) for t, n in (budgets or {}).items()}
        if getattr(self, "vtbudget", None) is not None:   # el presupuesto propio de cada árbol (0: el general)
            for i in range(1, VT_TREES_MAX + 1):
                t = next((t for t, j in want.values() if j == i), None)
                b.map_update(self.vtbudget, struct.pack("<I", i), struct.pack("<Q", own.get(t, 0) if t else 0))
        self.budgets = {t: n for t, n in own.items() if t in {x for x, _i in want.values()}}
        with self._live_lock():
            self._set_budgets({t: i for t, i in want.values()}, budget, window_s, actor_budgets, pool_caps, live_budgets,
                              live_learning, live_watch)
        return self.trees

    def _set_budgets(self, trees: dict, budget: int, window_s: int, actor_budgets, pool_caps, live_budgets,
                     live_learning, live_watch: bool) -> None:
        """El final de `set`, sin que la pasada de lo vivo escriba a la vez."""
        self.trees = trees
        self.budget, self.window_s = int(budget), int(window_s)
        if getattr(self, "vabudget", None) is not None:   # lo aprendido de cada cuenta en cada árbol
            ab = {struct.pack("<Q", (int(uid) & 0xFFFFFFFF) << 32 | self.trees[t]): struct.pack("<Q", int(n))
                  for (t, uid), n in list((actor_budgets or {}).items())[:VT_ACTORS_MAX] if t in self.trees}
            for k in list(b.map_items(self.vabudget, 8, 8, limit=VT_ACTORS_MAX)):
                if k not in ab:
                    b.map_delete(self.vabudget, k)
            for k, v in ab.items():
                b.map_update(self.vabudget, k, v)
            self.actor_budgets = {(t, int(uid)): int(n) for (t, uid), n in (actor_budgets or {}).items()
                                  if t in self.trees}
        if getattr(self, "vtlcap", None) is not None:   # ktrees-map: la reserva común de cada árbol
            for i in range(1, VT_TREES_MAX + 1):
                t = next((t for t, j in self.trees.items() if j == i), None)
                n = int((pool_caps or {}).get(t) or 0) if t else 0
                b.map_update(self.vtlcap, struct.pack("<I", i), struct.pack("<Q", n))
            self.pool_caps = {t: int(n) for t, n in (pool_caps or {}).items() if t in self.trees}
        self.live_budgets = {(t, int(acct)): int(n) for (t, acct), n in (live_budgets or {}).items() if t in self.trees}
        self.live_learning = {t for t in live_learning or () if t in self.trees}
        self.live_watch = bool(live_watch)
        if getattr(self, "vllearn", None) is not None:
            learning = {self.trees[t] for t in self.live_learning}
            for i in range(1, VT_TREES_MAX + 1):
                b.map_update(self.vllearn, struct.pack("<I", i), struct.pack("<Q", int(i in learning)))
        self._live_put_budgets()

    def _live_lock(self):
        """El de los mapas de lo vivo: la pasada va en su hilo, y `set` y `close` en otros. No se sujeta leyendo /proc."""
        return self.__dict__.setdefault("_live_lk", threading.RLock())

    def _m(self, op: str, *args, **kw):
        """Una operación de bpflsm sobre los mapas, si el freno sigue abierto (cerrado, sus números de descriptor ya
        pueden ser de otra cosa: _LiveClosed)."""
        with self._live_lock():
            if self.__dict__.get("_closed"):
                raise _LiveClosed()
            return getattr(b, op)(*args, **kw)

    def _live_put_budgets(self) -> None:
        """vlbudget: lo aprendido de lo vivo. El de un contenedor, solo con el hueco que tiene ahora: antes de que el
        núcleo sepa de su hueco (vctr) y fuera al soltarlo, para que nunca lo use otro."""
        if getattr(self, "vlbudget", None) is None:
            return
        with self._live_lock():
            slots, want = self.__dict__.get("_ctr_slots") or {}, {}
            by_id = {i: slots[cg] for cg, i in list((self.__dict__.get("_ctr_ids") or {}).items()) if cg in slots}
            for (t, acct), n in (getattr(self, "live_budgets", None) or {}).items():
                if acct >= VT_ID_CTR:
                    if acct not in by_id:
                        continue
                    acct = VT_WHO_CTR | by_id[acct]
                if t in self.trees and len(want) < VT_ACTORS_MAX:
                    want[struct.pack("<Q", (acct & 0xFFFFFFFF) << 32 | self.trees[t])] = struct.pack("<Q", n)
            self._put_all(self.vlbudget, 8, 8, VT_ACTORS_MAX, want)

    def seed_live(self, proc: str = "/proc", limit: int = LIVE_MAPS_MAX, budget_s: float | None = None,
                  max_pids: int | None = None, full: bool = False) -> dict:
        """ktrees-map, la pasada del gate (en su propio hilo, si algo la pide: _live_due; con `full`, siempre): de
        /proc/*/maps, lo proyectado compartido y con escritura de cada fichero de un árbol, por cuenta: la del uid (o la
        del dueño de su espacio de usuarios, si el núcleo también la usa), la de su contenedor si el uid no es del host,
        o la aprendida. Un fichero es de un árbol por su sitio en su sistema de ficheros (el montaje que lo da y su ruta
        dentro), se llame como se llame en el espacio de montajes del proceso. Es la cuenta exacta:
          · lo que el núcleo no vio hacerse (proyectado antes de arrancar el gate o de que el árbol se vigilara, o fuera y
            movido dentro) va a vlive sin address_space, hasta el presupuesto de su cuenta; lo que le sobra no entra y la
            cuenta queda «por encima» (VT_LF_OVER: su siguiente nueva se niega, y aviso; en un árbol que aún aprende lo
            vivo, solo el aviso);
          · lo que el núcleo apuntó y su cuenta ya no tiene en dos pasadas limpias, fuera (otra puede tener el fichero);
          · con la reserva de un árbol llena, la que más lleva por encima de su mínimo queda marcada (VT_LF_TOP: con el
            mapa lleno paga ella) y aviso con todas, ordenadas;
          · un uid que no es del host ni de un contenedor conocido que pasa de VT_LIVE_G: aviso.
        Pone también los uid del host (vhostuid: los de getpwall y los que NSS resuelve con getpwuid, como los de sssd o
        LDAP sin enumerar) y los contenedores (vctr: cada uno con su hueco, el mismo de una pasada a otra mientras quede
        algo vivo suyo).
        Por vueltas: cada llamada hace como mucho `budget_s` segundos o `max_pids` procesos (al menos uno) y la siguiente
        sigue donde quedó; sin topes, la pasada entera. Lo que pasa del presupuesto de una cuenta solo se cuenta (sin abrir
        el fichero ni guardar su clave). Si los árboles o los presupuestos cambian a mitad, empieza de nuevo. Devuelve
        {"done", "seeded", "over", "full", "strangers"}: lo de los avisos, con done=True al acabar una pasada; e "idle" si
        nada la pedía."""
        out: dict = {"done": False, "seeded": 0, "over": [], "full": [], "strangers": []}
        try:
            return self._seed_live(out, proc, limit, budget_s, max_pids, full)
        except _LiveClosed:
            self._live_cycle = None
            return {"done": True, "seeded": 0, "over": [], "full": [], "strangers": []}

    def _seed_live(self, out: dict, proc: str, limit: int, budget_s, max_pids, full: bool) -> dict:
        if getattr(self, "vlive", None) is None or not getattr(self, "trees", None):
            self._live_cycle = None
            return {**out, "done": True}
        cy = self.__dict__.get("_live_cycle")
        if cy is None and not full and not self._live_due(proc):
            return {**out, "done": True, "idle": True}
        if cy is None or cy["proc"] != proc or cy["fp"] != self._live_fingerprint():
            cy = self._live_begin(proc)
            if cy is None:
                return {**out, "done": True}
        t0, n = time.monotonic(), 0
        while cy["i"] < len(cy["pids"]) or self._live_relist(cy, proc):
            pid = cy["pids"][cy["i"]]
            cy["i"] += 1
            n += 1
            self._live_pid(cy, proc, pid, limit)
            if (max_pids is not None and n >= max_pids and cy["i"] < len(cy["pids"])) \
                    or (budget_s is not None and time.monotonic() - t0 >= budget_s and cy["i"] < len(cy["pids"])):
                return out
        self._live_cycle = None
        with self._live_lock():
            if cy["fp"] != self._live_fingerprint():
                return out   # cambiaron a mitad: la siguiente empieza de nuevo
            last = self._live_commit(cy, out)
        last["hot"] = self._live_hot(last)
        out["done"] = True
        return out

    def _live_relist(self, cy: dict, proc: str) -> bool:
        """Al acabar la lista: ¿hay procesos nuevos por leer? (los hijos nacidos mientras tanto). Los que queden tras
        LIVE_RELISTS vueltas no se leen: lo apuntado de sus cuentas no se da por suelto en esta pasada."""
        try:
            new = sorted({p for p in os.listdir(proc) if p.isdigit()} - cy["listed"], key=int)
        except OSError:
            cy["lost"] = True
            return False
        if not new:
            return False
        if cy["relists"] < LIVE_RELISTS:
            cy["relists"] += 1
            cy["listed"].update(new)
            cy["pids"] += new
            return True
        for pid in new[:LIVE_ROUND_PIDS]:
            got = self._live_account(cy, proc, pid)
            if got is None:
                cy["lost"] = cy["lost"] or os.path.exists(f"{proc}/{pid}")
            else:
                cy["kept"].update(self._live_accounts_of(got))
        cy["lost"] = cy["lost"] or len(new) > LIVE_ROUND_PIDS
        return False

    def _live_due(self, proc: str) -> bool:
        """¿Hace falta leer el maps de todos los procesos? Solo si algo pudo cambiar lo que dijo la última pasada: el
        núcleo cuenta lo que se proyecta desde que el freno está cargado, así que queda
          · otros árboles o presupuestos (o ninguna pasada aún), y un passwd cambiado;
          · algo movido dentro de un árbol (vstate[VT_MOVED], lo apunta vt_rename antes de que el cambio de nombre acabe: por
            eso una vuelta más, `again`);
          · un proceso que no contestó en la última;
          · la reserva de un árbol que se llena, o una cuenta desconocida que pasa de VT_LIVE_G (el aviso);
          · lo sembrado, y lo de las cuentas marcadas, que ya no esté: solo se vuelve a leer el maps de esos procesos;
          · y cada LIVE_FULL_S, aunque nada lo pida (LIVE_LEARN_S mientras algún árbol aprende lo vivo).
          · los huecos de contenedor, agotados (los de los que ya no están se sueltan en la pasada).
        De paso, los procesos nuevos: el hueco de su contenedor o su uid del host, sin leer su maps; y lo sembrado sin
        generación que el núcleo ya apuntó con la suya (_live_twins)."""
        last = self.__dict__.get("_live_last")
        if last is None or last["proc"] != proc or last["fp"] != self._live_fingerprint():
            return True
        if time.monotonic() - last["at"] >= (LIVE_LEARN_S if getattr(self, "live_watch", False) else LIVE_FULL_S):
            return True
        if not getattr(self, "live_kernel", True):
            return False       # el núcleo no lleva lo vivo (cuenta una vez por fichero y ventana): la pasada, solo aviso
        if not getattr(self, "live_moves", True) or last["again"] or last["unanswered"]:
            return True
        if _mtime_ns(PASSWD) != self.__dict__.get("_pw_mtime") or self._live_mark() != last["mark"]:
            return True
        try:
            pids = {p for p in os.listdir(proc) if p.isdigit()}
        except OSError:
            return False
        last["strange"].clear()                       # (lo que no resolvía NSS se vuelve a mirar: LIVE_PW_NEG_TTL_S)
        self._live_twins(last)
        self._live_new(last, proc, pids)
        if len(self.__dict__.get("_ctr_slots") or {}) >= VT_CTR_MAX - 1:
            return True
        hot = self._live_hot(last)
        if hot - last["hot"]:
            return True
        last["hot"] = hot
        return self._live_gone(last, proc, pids)

    def _live_mark(self) -> int:
        """vstate[VT_MOVED]: lo que vt_rename vio entrar en un árbol."""
        got = self._m("map_items", self.vstate, 4, 8, limit=8).get(struct.pack("<I", VT_MOVED))
        return struct.unpack("<Q", got)[0] if got else 0

    def _live_twins(self, last: dict) -> None:
        """Lo sembrado sin generación (su sistema de ficheros no la da, o no se pudo abrir) y proyectado otra vez: el
        núcleo lo apunta con la suya y sería dos. Si la cuenta de una de esas cuentas subió, se busca y queda la del
        núcleo."""
        if not last["blind"]:
            return
        with self._live_lock():
            counts = {k: struct.unpack("<Q", v)[0]
                      for k, v in self._m("map_items", self.vlivecnt, 8, 8, limit=VT_LIVE_CNT_MAX).items()}
            if all(counts.get(k, 0) <= n for k, n in last["blind"].items()):
                return
            items = self._m("map_items", self.vlive, 24, 16, limit=VT_LIVE_MAX)
            for k in _live_doubles(items):
                self._m("map_delete", self.vlive, k)
                less = [k[:8]]
                if struct.unpack_from("<Q", items[k], 8)[0]:
                    less.append(struct.pack("<Q", (VT_POOL << 32) | (struct.unpack_from("<Q", k)[0] & 0xFFFFFFFF)))
                for ck in less:
                    if counts.get(ck):
                        counts[ck] -= 1
                        self._m("map_update", self.vlivecnt, ck, struct.pack("<Q", counts[ck]))
            last["blind"] = {k: counts.get(k, 0) for k in last["blind"]}

    def _live_new(self, last: dict, proc: str, pids: set) -> None:
        """Los procesos que no estaban en la última vuelta: su contenedor tiene su mínimo desde ya, y una cuenta que solo da
        NSS vale como del host. Como mucho LIVE_ROUND_PIDS; los demás, en la siguiente. Cada uno se mira en dos vueltas: el
        que se vio recién creado aún podía no estar en su cgroup o con su uid."""
        new = sorted(pids - last["pids"], key=int)[:LIVE_ROUND_PIDS]
        again, last["young"] = (last["young"] & pids) - set(new), set(new)
        last["pids"] = (last["pids"] & pids) | last["young"]
        for pid in [*sorted(again, key=int), *new]:
            slots, hosts = len(self.__dict__.setdefault("_ctr_slots", {})), len(last["hosts"])
            who = self._live_account(last, proc, pid)
            if who is None:
                continue
            if len(self._ctr_slots) != slots:
                self._live_put_budgets()              # antes que su hueco: con él, ya vale lo aprendido suyo
                self._m("map_update", self.vctr, struct.pack("<Q", who[2]), struct.pack("<I", self._ctr_slots[who[2]]))
            if len(last["hosts"]) != hosts:
                self._m("map_update", self.vhostuid, struct.pack("<I", who[0]), struct.pack("<I", 1))

    def _live_hot(self, last: dict) -> set:
        """Las cuentas de vlivecnt que piden aviso: la reserva llena de un árbol y una cuenta desconocida que pasa de
        VT_LIVE_G. La que NSS ya da por buena pasa a ser del host."""
        names = {i: t for t, i in self.trees.items()}
        caps, hot = getattr(self, "pool_caps", None) or {}, set()
        for k, v in self._m("map_items", self.vlivecnt, 8, 8, limit=VT_LIVE_CNT_MAX).items():
            (who_tree,), (n,) = struct.unpack("<Q", k), struct.unpack("<Q", v)
            who, t = who_tree >> 32, names.get(who_tree & 0xFFFFFFFF)
            if t is None or not n:
                continue
            if who == VT_POOL:
                if caps.get(t) and n >= int(caps[t]):
                    hot.add(k)
            elif who & WHO_KTHREAD or (t, who) in last["learned"] or (t, who) in last["live"] or who in last["hosts"]:
                continue                              # un contenedor (VT_WHO_CTR), el propio núcleo, o una cuenta conocida
            elif self._live_is_host(last, who):
                self._m("map_update", self.vhostuid, struct.pack("<I", who), struct.pack("<I", 1))
            elif n > VT_LIVE_G:
                hot.add(k)
        return hot

    def _live_gone(self, last: dict, proc: str, pids: set) -> bool:
        """¿Falta algo de lo que la última pasada dejó sembrado, o de una cuenta marcada?"""
        for pid, (started, idents) in last["watch"].items():
            if pid not in pids or _started(proc, pid) != started:
                return True
            text = self._live_maps(proc, pid, last["limit"])
            if not text or idents - {(ln[3], ln[4], ln[5]) for ln in _live_lines(text)}:
                return True
        return False

    def _live_maps(self, proc: str, pid: str, limit: int):
        reader = self.__dict__.get("_maps_reader") or self.__dict__.setdefault("_maps_reader", _MapsReader())
        return reader.read(f"{proc}/{pid}/maps", pid, limit)

    def _live_fingerprint(self) -> tuple:
        """Lo que la pasada toma del freno: si cambia a mitad, lo contado ya no vale."""
        return (tuple(sorted((getattr(self, "trees", None) or {}).items())), getattr(self, "budget", None),
                tuple(sorted((getattr(self, "budgets", None) or {}).items())),
                tuple(sorted((getattr(self, "actor_budgets", None) or {}).items())),
                tuple(sorted((getattr(self, "pool_caps", None) or {}).items())),
                tuple(sorted((getattr(self, "live_budgets", None) or {}).items())),
                tuple(sorted(getattr(self, "live_learning", None) or ())))

    def _live_hosts(self) -> set:
        """Los uid de getpwall, recordados LIVE_PW_TTL_S (con LDAP que enumera, pedirlos cuesta)."""
        got = self.__dict__.get("_pw_all")
        now = time.monotonic()
        if got is None or now - got[1] >= LIVE_PW_TTL_S:
            got = self._pw_all = (_host_uids(), now)
        return got[0]

    def _live_is_host(self, cy: dict, uid: int) -> bool:
        """¿Es una cuenta del host? Las de getpwall, y las que resuelve getpwuid (recordado LIVE_PW_TTL_S por uid)."""
        if uid in cy["hosts"]:
            return True
        if uid in cy["strange"]:
            return False
        cache = self.__dict__.setdefault("_pw_uid", {})
        now = time.monotonic()
        got = cache.get(uid)
        if got is None or now - got[1] >= (LIVE_PW_TTL_S if got[0] else LIVE_PW_NEG_TTL_S):
            if len(cache) >= VT_HOSTUID_MAX:
                cache.clear()
            got = cache[uid] = (_uid_resolves(uid), now)
        (cy["hosts"] if got[0] else cy["strange"]).add(uid)
        return got[0]

    def _live_slot(self, cg: int, ident: int | None = None) -> int | None:
        """El hueco del contenedor de ese cgroup: el que ya tenía, o el primero libre. `ident`: quién es."""
        with self._live_lock():
            slots = self.__dict__.setdefault("_ctr_slots", {})
            if cg not in slots:
                used = set(slots.values())
                free = next((i for i in range(1, VT_CTR_MAX) if i not in used), None)
                if free is None:
                    return None
                slots[cg] = free
            if ident is not None:
                self.__dict__.setdefault("_ctr_ids", {})[cg] = ident
            return slots[cg]

    def _live_begin(self, proc: str) -> dict | None:
        mark, at = self._live_mark(), time.monotonic()   # antes que nada: lo que entre desde aquí pide otra pasada
        try:
            pids = sorted((p for p in os.listdir(proc) if p.isdigit()), key=int)
        except OSError:
            return None
        pw = _mtime_ns(PASSWD)
        if pw != self.__dict__.get("_pw_mtime"):   # passwd cambió (una cuenta nueva): lo de NSS, otra vez
            self._pw_mtime = pw
            self.__dict__.pop("_pw_all", None)
            self.__dict__.pop("_pw_uid", None)
        cy = {"proc": proc, "fp": self._live_fingerprint(), "pids": pids, "i": 0, "ids": dict(self.trees),
              "trees": sorted(self.trees.items(), key=lambda ti: -len(ti[0])),
              "learned": {(t, uid) for t, uid in (getattr(self, "actor_budgets", None) or {})},
              "live": set(getattr(self, "live_budgets", None) or {}),
              "learning": set(getattr(self, "live_learning", None) or ()),
              "hosts": set(self._live_hosts()), "strange": set(), "ctrs": set(), "found": {}, "per": {}, "gens": {},
              "counted": 0, "init_ns": _ns_ino(proc, 1), "unanswered": [], "mark": mark, "at": at, "limit": 0,
              "whose": {}, "keys": {}, "blind": set(), "listed": set(pids), "relists": 0, "lost": False,
              "kept": set(), "shown": {}, "nshown": 0,
              "tables": {}, "placed": {}, "table_of": (None, None), "mnt_ns": _ns_ino(proc, "self", "mnt")}
        # dónde está cada árbol: su sistema de ficheros y su ruta dentro (sin mountinfo que leer, solo por el nombre)
        raw = _read_mounts(f"{proc}/self/mountinfo")
        cy["mounts"], cy["coords"] = _mount_table(raw or ""), None
        if cy["mounts"]:
            at_ = [(_fs_place(t, cy["mounts"], None), t, tid) for t, tid in cy["trees"]]
            cy["coords"] = sorted(((p[0], p[1], t, tid) for p, t, tid in at_ if p), key=lambda c: -len(c[1]))
        self._live_cycle = cy
        return cy

    def _live_account(self, cy: dict, proc: str, pid: str) -> tuple | None:
        """(su cuenta, si es del host, el cgroup de su contenedor) de un proceso, o None si ya no está."""
        try:
            with open(f"{proc}/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
                uid = next(int(ln.split()[1]) for ln in f.read(8192).split("\n") if ln.startswith("Uid:"))
        except (OSError, StopIteration, ValueError, IndexError):
            return None
        # el dueño de su espacio de usuarios, solo si los programas cargados también cuentan por él: la misma cuenta
        who = _userns_owner(proc, pid, uid, cy["init_ns"]) if getattr(self, "live_owner", True) else uid
        # de quién: getpwall; si no, su contenedor (todos: el que aún no proyectó nada también tiene su mínimo); y solo
        # fuera de un contenedor, getpwuid (nss-mymachines da por cuentas los uid de los contenedores de machined)
        if who in cy["hosts"]:
            return who, True, None
        box = _container_cgroup(proc, pid)
        if box is not None and self._live_slot(*box) is not None:
            cy["ctrs"].add(box[0])
            return who, False, box[0]
        return who, self._live_is_host(cy, who), None

    def _live_accounts_of(self, got: tuple) -> set:
        """Las cuentas con las que el núcleo pudo apuntar lo de un proceso: la suya y la de su contenedor."""
        who, _host, ctr = got
        return {who} | ({VT_WHO_CTR | self._ctr_slots[ctr]} if ctr is not None else set())

    def _live_table(self, cy: dict, proc: str, pid: str) -> tuple:
        """(su nombre, los montajes) del espacio de montajes de un proceso: maps da las rutas de allí."""
        if cy["table_of"][0] != pid:
            got, ns = ("", cy["mounts"]), _ns_ino(proc, pid, "mnt")
            if ns is not None and ns != cy["mnt_ns"]:
                src, base = _ns_rooted(proc, pid, ns)
                key = (ns, base)
                if key not in cy["tables"]:
                    if len(cy["tables"]) >= LIVE_TABLES:
                        cy["tables"].clear()
                    cy["tables"][key] = _mount_table(_read_mounts(f"{proc}/{src}/mountinfo") or "", base)
                got = (key, cy["tables"][key])
            cy["table_of"] = (pid, got)
        return cy["table_of"][1]

    def _live_place(self, cy: dict, proc: str, pid: str, folder: str, dev: str) -> tuple:
        """(tipo del sistema de ficheros, dónde) de una carpeta de un maps; dónde es (árbol, id, su ruta en el host), False
        si no es de ningún árbol o None si ningún montaje la da."""
        name, table = self._live_table(cy, proc, pid)
        k, memo = (name, folder, dev), cy["placed"]
        if k not in memo:
            if len(memo) >= LIVE_PLACES:
                memo.clear()
            at = _fs_place(folder, table, _maps_dev(dev))
            hit = None
            if at is not None:
                inside = at[1].rstrip("/") + "/"
                hit = next(((t, tid, t.rstrip("/") + "/" + inside[len(root.rstrip("/")) + 1:])
                            for d, root, t, tid in cy["coords"]
                            if d == at[0] and inside.startswith(root.rstrip("/") + "/")), False)
            memo[k] = (at[2] if at else "", hit)
        return memo[k]

    def _live_hit(self, cy: dict, proc: str, pid: str, parts: list) -> tuple:
        """(tipo, (árbol, id, el fichero en el host, su inodo) o None) de una línea de maps. Con el montaje sabido basta su
        sitio; sin él (un montaje ya quitado de su espacio), o con el nombre « (deleted)», tiene que estar allí y ser él."""
        path, ino = parts[5], int(parts[4])
        folder, _sep, name = path.rpartition("/")
        kind, hit = self._live_place(cy, proc, pid, folder or "/", parts[3]) if cy["coords"] is not None else ("", None)
        sure = not name.endswith(" (deleted)")
        if hit is False:
            return kind, None
        if hit is None:
            hit = next(((t, i, folder + "/") for t, i in cy["trees"] if path.startswith(t.rstrip("/") + "/")), None)
            if hit is None:
                return kind, None
            if cy["coords"] is not None:
                sure = False
                if _maps_dev(parts[3]) not in {c[0] for c in cy["coords"] if c[2] == hit[0]}:
                    return kind, None
        file, ino = hit[2] + name, None if kind == "overlay" else ino   # overlay: maps y stat pueden dar otro inodo
        if not sure and self._live_gen(cy, file, ino) is False:
            return kind, None
        return kind, (hit[0], hit[1], file, ino)

    @staticmethod
    def _live_gen(cy: dict, file: str, ino: int | None):
        """La generación de ese fichero (_generation), recordada en la pasada. maps escribe un salto de línea como \\012."""
        k = (file, ino)
        if k not in cy["gens"]:
            got = _generation(file, ino)
            if got is False and "\\012" in file:
                got = _generation(file.replace("\\012", "\n"), ino)
            cy["gens"][k] = got
        return cy["gens"][k]

    def _live_class(self, cy: dict, t: str, acct: int, stable: int) -> tuple[int, int]:
        """(lo que le es suyo, si lo demás sale de la reserva) de una cuenta en un árbol, como en el núcleo (_vt_live)."""
        if (t, acct) in cy["learned"] or (t, stable) in cy["live"] or t in cy["learning"]:
            return 0, 0
        return (VT_LIVE_G if acct in cy["hosts"] or acct & VT_WHO_CTR == VT_WHO_CTR else 0), 1

    def _live_pid(self, cy: dict, proc: str, pid: str, limit: int) -> None:
        """Un proceso de la pasada: su cuenta y, si es de un contenedor, su hueco; lo suyo proyectado en los árboles."""
        got = self._live_account(cy, proc, pid)
        if got is None:
            # sigue ahí y no se sabe de quién es: nada se da por suelto en esta pasada (el que acabó ya no tiene nada)
            cy["lost"] = cy["lost"] or os.path.exists(f"{proc}/{pid}")
            return
        who, host, ctr = got
        both = self._live_accounts_of(got)
        cy["limit"] = limit
        text = self._live_maps(proc, pid, limit)
        seen = self.__dict__.setdefault("_live_seen", {})
        if text is False:
            # no contesta: no sale gratis. Lo que se le vio la última vez (el mismo proceso: su arranque) cuenta otra
            # vez; si nunca se le vio, lo de su cuenta se queda como estaba (la pasada solo añade: _live_commit)
            cy["unanswered"].append(int(pid))
            last = seen.get(pid)
            if last is None or last[0] != _started(proc, pid):
                return
            lines = last[1]
        elif text is None:
            seen.pop(pid, None)
            cy["kept"] |= both
            return
        else:
            lines = _live_lines(text)
            if pid in getattr(self.__dict__.get("_maps_reader"), "cut", ()):   # más de lo que se guarda: lo leído cuenta, y lo demás no se da por suelto
                cy["unanswered"].append(int(pid))
        if len(lines) + cy["nshown"] <= 2 * VT_LIVE_MAX:
            cy["nshown"] += len(lines)
            for acct in both if lines else ():
                cy["shown"].setdefault(acct, set()).update(int(p[4]) for p in lines)
        else:
            cy["lost"] = True
        mine = []
        for parts in lines:
            kind, hit = self._live_hit(cy, proc, pid, parts)
            if kind == "overlay":
                cy["kept"] |= both             # el inodo que da maps puede no ser el que apunta el núcleo
            if hit is None:
                continue
            mine.append(parts)
            t, tid, file, ino = hit
            acct = who if ctr is None or (t, who) in cy["learned"] else VT_WHO_CTR | self._ctr_slots[ctr]
            stable = who if acct == who else self.__dict__.get("_ctr_ids", {}).get(ctr, acct)
            st = cy["per"].get((t, acct))
            if st is None:
                g, pool = self._live_class(cy, t, acct, stable)
                cap = max(self._budget_of(t, acct if acct == who else None) or self.budget,
                          (getattr(self, "live_budgets", None) or {}).get((t, stable), 0))
                st = cy["per"][(t, acct)] = {"n": 0, "above": 0, "g": g, "uid": who, "pool": pool, "seen": set(),
                                             "cap": cap, "who": stable, "known": host or acct != who}
            ident = (parts[3], parts[4])   # el dispositivo y el inodo, como los da maps
            cy["whose"].setdefault(pid, {})[ident] = (t, acct, parts[5])
            if ident in st["seen"]:
                continue
            if st["n"] >= st["cap"] and cy["counted"] >= VT_LIVE_MAX:
                continue
            st["seen"].add(ident)
            cy["counted"] += 1
            st["n"] += 1
            if st["n"] > st["cap"]:
                continue                   # pasado su presupuesto: contado, sin abrir el fichero ni guardar la clave
            gen = self._live_gen(cy, file, ino)
            key = struct.pack("<QQII", ((acct & 0xFFFFFFFF) << 32) | tid, int(parts[4]), int(gen or 0), 0)
            if gen is None or gen is False:
                cy["blind"].add(key)
            cy["found"].setdefault(key, bool(st["pool"] and st["n"] > st["g"]))
            cy["keys"][(t, acct, ident)] = key
        if text is not False:
            if mine:
                seen[pid] = (_started(proc, pid), mine[:LIVE_SEEN_LINES])
            else:
                seen.pop(pid, None)

    def _live_since(self, kind: str, who, tree: str, now: dict) -> int:
        """Desde cuándo dura eso (un episodio, un aviso): `now` junta los que siguen en esta pasada."""
        k = (kind, who, tree)
        now[k] = self.__dict__.setdefault("_live_episodes", {}).get(k) or int(time.time())
        return now[k]

    def _live_commit(self, cy: dict, out: dict) -> dict:
        """Lo de una pasada entera, a los mapas: lo sembrado, las marcas, los uid del host, los huecos y las cuentas. Si
        algún proceso no dejó leer su maps (unanswered), la pasada solo añade: lo de él no se puede dar por desaparecido
        (lo sembrado se queda, las marcas se juntan con las de antes, ningún uid del host se suelta); si no, un proceso
        que retiene su mmap_lock haría olvidar lo suyo y proyectar otro presupuesto entero encima. Su contenedor sí se
        sabe (su cgroup se lee antes que su maps, y no toma el mmap_lock): su hueco sigue."""
        ids, per = cy["ids"], cy["per"]
        partial = bool(cy["unanswered"])
        alive = set(cy["pids"])
        seen = self.__dict__.setdefault("_live_seen", {})
        for pid in [p for p in seen if p not in alive]:   # lo de los que ya no están, fuera
            del seen[pid]
        flags: dict[bytes, int] = {}
        marked: set = set()          # las cuentas cuya marca se quita en cuanto suelten algo
        now: dict = {}               # los avisos que siguen: (qué, cuenta, árbol) → desde cuándo
        for (t, acct), st in per.items():   # cada cuenta, hasta su presupuesto: lo que sobra la deja «por encima»
            cap = st["cap"]
            st["above"] = max(0, min(st["n"], cap) - st["g"]) if st["pool"] else 0
            if st["n"] > cap:
                learning = t in cy["learning"]
                if not learning:
                    flags[struct.pack("<Q", ((acct & 0xFFFFFFFF) << 32) | ids[t])] = VT_LF_OVER
                marked.add((t, acct))
                out["over"].append({"tree": t, "account": acct, "who": st["who"], "uid": st["uid"], "n": st["n"],
                                    "budget": cap, "learning": learning, "since": self._live_since(
                                        "learning-over" if learning else "over", st["who"], t, now)})
            elif not st["known"] and st["n"] > VT_LIVE_G and not ({(t, acct), (t, st["who"])} & (cy["learned"] | cy["live"])):
                out["strangers"].append({"tree": t, "who": st["who"], "uid": st["uid"], "n": st["n"],
                                         "since": self._live_since("stranger", st["who"], t, now)})
        for t, tid in ids.items():   # la reserva de cada árbol: llena, se marca a la que más lleva (y paga el mapa lleno)
            cap = int((getattr(self, "pool_caps", None) or {}).get(t) or 0)
            holders = sorted(((st["above"], acct, st) for (tt, acct), st in per.items() if tt == t and st["above"]),
                             key=lambda x: -x[0])
            if cap and sum(h[0] for h in holders) >= cap:
                top = holders[0][1]
                k = struct.pack("<Q", ((top & 0xFFFFFFFF) << 32) | tid)
                flags[k] = flags.get(k, 0) | VT_LF_TOP
                marked |= {(t, acct) for _above, acct, _st in holders}
                out["full"].append({"tree": t, "reserve": cap, "since": self._live_since("full", None, t, now),
                                    "accounts": [{"account": acct, "who": st["who"], "uid": st["uid"], "above": above, "n": st["n"]}
                                                 for above, acct, st in holders]})
        final = self._live_entries(cy, out, partial)
        slots = self.__dict__.setdefault("_ctr_slots", {})
        self._live_marks(cy, final, {VT_WHO_CTR | s: cg for cg, s in slots.items()})
        counts: dict[bytes, int] = {}
        live_slots: set = set()
        for k, v in final.items():
            who_tree = struct.unpack_from("<Q", k)[0]
            ck = struct.pack("<Q", who_tree)
            counts[ck] = counts.get(ck, 0) + 1
            if struct.unpack_from("<Q", v, 8)[0]:
                pk = struct.pack("<Q", (VT_POOL << 32) | (who_tree & 0xFFFFFFFF))
                counts[pk] = counts.get(pk, 0) + 1
            if (who_tree >> 32) & VT_WHO_CTR == VT_WHO_CTR:
                live_slots.add((who_tree >> 32) & ~VT_WHO_CTR & 0xFFFFFFFF)
        for cg, slot in list(slots.items()):   # un hueco se suelta cuando ni su contenedor ni nada vivo suyo quedan
            if cg not in cy["ctrs"] and slot not in live_slots:
                del slots[cg]
                self.__dict__.get("_ctr_ids", {}).pop(cg, None)
        hosts = set(cy["hosts"])
        if partial:   # lo de antes, con lo de ahora
            for k, v in self._m("map_items", self.vliveflag, 8, 8, limit=VT_LIVE_CNT_MAX).items():
                if (struct.unpack("<Q", k)[0] & 0xFFFFFFFF) not in {ids[t] for t in cy["learning"] if t in ids}:
                    flags[k] = flags.get(k, 0) | struct.unpack("<Q", v)[0]
            hosts |= {struct.unpack("<I", k)[0]
                      for k in self._m("map_items", self.vhostuid, 4, 4, limit=VT_HOSTUID_MAX)}
        self._put_all(self.vliveflag, 8, 8, VT_LIVE_CNT_MAX, {k: struct.pack("<Q", v) for k, v in flags.items()})
        self._put_all(self.vhostuid, 4, 4, VT_HOSTUID_MAX, {struct.pack("<I", u): struct.pack("<I", 1)
                                                            for u in sorted(hosts)[:VT_HOSTUID_MAX]})
        self._live_put_budgets()     # antes que los huecos: uno nuevo empieza con lo suyo, y lo de uno soltado ya no está
        self._put_all(self.vctr, 8, 4, VT_CTR_MAX, {struct.pack("<Q", cg): struct.pack("<I", slot)
                                                    for cg, slot in slots.items()})
        self._put_all(self.vlivecnt, 8, 8, VT_LIVE_CNT_MAX, {k: struct.pack("<Q", n) for k, n in counts.items()},
                      zero=True)
        old = self.__dict__.get("_live_episodes") or {}
        if cy["unanswered"]:
            out["unanswered"] = {"n": len(cy["unanswered"]), "pids": cy["unanswered"][:16],
                                 "since": self._live_since("unanswered", None, "", now)}
        self._live_episodes = {**old, **now} if partial else now
        sown = {k for k, v in final.items() if struct.unpack_from("<Q", v)[0] == 0}
        watch = {}
        for pid, mine in cy["whose"].items():
            idents = {(*i, path) for i, (t, acct, path) in mine.items()
                      if (t, acct) in marked or cy["keys"].get((t, acct, i)) in sown}
            if idents and pid in seen:
                watch[pid] = (seen[pid][0], idents)
        prev = self.__dict__.get("_live_last") or {}
        self._live_last = {
            **{k: cy[k] for k in ("proc", "fp", "at", "mark", "hosts", "strange", "ctrs", "learned", "live", "init_ns",
                                  "limit")},
            "pids": alive, "unanswered": partial, "again": cy["mark"] != prev.get("mark", 0), "watch": watch, "hot": set(),
            "young": {p for p in alive if p not in prev.get("pids", ())} if prev else set(),
            "blind": {k[:8]: counts.get(k[:8], 0) for k in cy["blind"] & sown},
            "n": {(t, st["who"]): st["n"] for (t, _acct), st in per.items()}}
        return self._live_last

    def _live_entries(self, cy: dict, out: dict, partial: bool) -> dict:
        """vlive al día: fuera lo sembrado que ya no se ve (con todo leído) y lo que el núcleo apuntó y su cuenta ya no
        tiene en dos pasadas limpias; dentro lo nuevo. Un fichero sembrado sin generación que el núcleo ya apuntó con la
        suya es uno: queda la del núcleo. Devuelve lo que queda."""
        found = cy["found"]
        items = self._m("map_items", self.vlive, 24, 16, limit=VT_LIVE_MAX)
        final = dict(items)

        def drop(k):
            self._m("map_delete", self.vlive, k)
            final.pop(k, None)

        clean, old, unseen = not partial and not cy["lost"], self.__dict__.get("_live_unseen") or {}, {}
        for k, v in items.items():
            who_tree, ino = struct.unpack_from("<QQ", k)
            acct = who_tree >> 32
            if struct.unpack_from("<Q", v)[0] == 0:
                if not partial and k not in found:
                    drop(k)
            elif acct & WHO_KTHREAD and acct & VT_WHO_CTR != VT_WHO_CTR:
                continue                          # de un hilo del núcleo: no sale en ningún maps
            elif acct in cy["kept"] or ino in cy["shown"].get(acct, ()):
                continue
            elif not clean:
                if k in old:
                    unseen[k] = old[k]
            elif k in old:
                drop(k)
            else:
                unseen[k] = 1
        self._live_unseen = unseen
        for k in _live_doubles({**final, **{k: bytes(16) for k in found if k not in final}}):
            found.pop(k, None)
            if k in final:
                drop(k)
        for k, pool in found.items():
            if k in final:
                continue
            v = struct.pack("<QQ", 0, int(pool))
            try:
                self._m("map_update", self.vlive, k, v, BPF_NOEXIST)
            except OSError as err:
                if err.errno != errno.EEXIST:
                    break                         # lleno: lo que no entra, lo niega el núcleo al proyectar
                v = struct.pack("<QQ", 1, int(pool))      # el núcleo acaba de apuntarlo
            else:
                out["seeded"] += 1
            final[k] = v
        return final

    def _live_marks(self, cy: dict, final: dict, ctr_of: dict) -> None:
        """Lo que cada cuenta tiene de la reserva, según lo que es ahora (una que pasa a tener presupuesto aprendido deja
        de ocuparla): en vlive cambian de marca las que hagan falta, primero las sembradas."""
        names, by = {i: t for t, i in cy["ids"].items()}, {}
        for k in final:
            by.setdefault(struct.unpack_from("<Q", k)[0], []).append(k)
        for who_tree, keys in by.items():
            acct, t = who_tree >> 32, names.get(who_tree & 0xFFFFFFFF)
            if t is None:
                continue
            g, pool = self._live_class(cy, t, acct, self.__dict__.get("_ctr_ids", {}).get(ctr_of.get(acct), acct))
            want = max(0, len(keys) - g) if pool else 0
            have = [k for k in keys if struct.unpack_from("<Q", final[k], 8)[0]]
            if len(have) == want:
                continue
            on = len(have) < want
            pick = [k for k in keys if bool(struct.unpack_from("<Q", final[k], 8)[0]) != on]
            pick.sort(key=lambda k: struct.unpack_from("<Q", final[k])[0] != 0)
            for k in pick[:abs(len(have) - want)]:
                v = final[k][:8] + struct.pack("<Q", int(on))
                try:
                    self._m("map_update", self.vlive, k, v, BPF_EXIST)
                except OSError:
                    continue                      # el núcleo la acaba de quitar
                final[k] = v

    def _put_all(self, fd, ks: int, vs: int, limit: int, want: dict, zero: bool = False) -> None:
        """Deja en el mapa exactamente `want`. Con `zero` (cuentas que el núcleo puede estar subiendo), lo que sobra se
        queda primero a 0 y se borra si a la vez siguiente sigue a 0."""
        with self._live_lock():
            for k, v in self._m("map_items", fd, ks, vs, limit=limit).items():
                if k in want:
                    continue
                if zero and any(v):
                    self._m("map_update", fd, k, bytes(vs))
                else:
                    self._m("map_delete", fd, k)
            for k, v in want.items():
                self._m("map_update", fd, k, v)

    def live_sample(self) -> tuple | None:
        """(cuándo, {(árbol, cuenta): proyecciones vivas}) de la última pasada entera, para aprender lo que hace falta a la
        vez: lo que tenían los procesos, no lo apuntado (que incluye lo que el núcleo aún no recorrió). La cuenta de un
        contenedor, su identidad estable."""
        last = self.__dict__.get("_live_last")
        return (last["at"], dict(last["n"])) if last else None

    @staticmethod
    def _put_keyed(main: int, sub: int | None, ids: dict, main_max: int, sub_max: int) -> None:
        """{carpeta (ino, s_dev, subvolumen): id} a `main` ({ino, s_dev} → {id, subvolumen}) y, la clave que es de
        carpetas de varios subvolúmenes, a `sub` ({ino, s_dev | subvolumen << 32} → {id, subvolumen}) con VT_SUB_MANY en
        `main`. Sin `sub`, la primera."""
        by: dict[bytes, list] = {}
        for k, i in ids.items():
            by.setdefault(k[:16], []).append((struct.unpack_from("<Q", k, 16)[0] & 0xFFFFFFFF, i))
        top, low = {}, {}
        for k, subs in by.items():
            subs = sorted(set(subs))
            if len(subs) == 1 or sub is None:
                top[k] = struct.pack("<II", subs[0][1], subs[0][0])
                continue
            top[k] = struct.pack("<II", subs[0][1], VT_SUB_MANY)
            ino, dev = struct.unpack("<QQ", k)
            for sv, i in subs:
                low[struct.pack("<QQ", ino, (dev & 0xFFFFFFFF) | (sv << 32))] = struct.pack("<II", i, sv)
        for fd, items, limit in ((main, top, main_max), (sub, low, sub_max)):
            if fd is None:
                continue
            for k in list(b.map_items(fd, 16, 8, limit=limit)):
                if k not in items:
                    b.map_delete(fd, k)
            for k, v in list(items.items())[:limit]:
                b.map_update(fd, k, v)

    def windows_done(self, now_ns: int | None = None) -> dict:
        """Lo que se contó por ventana desde la última llamada, para aprender: {"actor": [(árbol, cuenta, cuenta de la
        ventana, su inicio)], "total": [(árbol, cuenta de la ventana, su inicio)], "now": {(árbol, cuenta): en la ventana
        en curso}}. Cada ventana acabada, una vez: la anterior que guardan vcount y vtotal, y la en curso si ya pasó su
        tiempo sin que nadie la cerrara (el reloj de bpf_ktime_get_ns es el monotónico)."""
        names = {i: t for t, i in self.trees.items()}
        seen = self.__dict__.setdefault("win_seen", {})
        now_ns = time.monotonic_ns() if now_ns is None else int(now_ns)
        win_ns = int(getattr(self, "window_s", 60) or 60) * 1_000_000_000
        out: dict = {"actor": [], "total": [], "now": {}}

        def finished(k, start, count, last_start, last_count) -> list:
            done = seen.setdefault(k, [])
            got = []
            for s_, n in ((last_start, last_count), (start, count) if start + win_ns <= now_ns else (0, 0)):
                if s_ and n and s_ not in done:
                    done.append(s_)
                    got.append((n, s_))
            del done[:-4]
            return got

        items = b.map_items(self.vcount, 8, 32, limit=4096)
        for k, v in items.items():
            key = struct.unpack("<Q", k)[0]
            tree = names.get(key & 0xFFFFFFFF)
            if tree is None:
                continue
            start, count, last_start, last_count = struct.unpack("<QQQQ", v)
            out["now"][(tree, key >> 32)] = count if start + win_ns > now_ns else 0
            for n, s_ in finished(k, start, count, last_start, last_count):
                out["actor"].append((tree, key >> 32, n, s_))
        for k in [k for k in seen if len(k) == 8 and k not in items]:
            seen.pop(k, None)
        if getattr(self, "vtotal", None) is not None:
            totals = b.map_items(self.vtotal, 4, 32, limit=VT_TREES_MAX + 1)
            for i, tree in names.items():
                k = struct.pack("<I", i)
                v = totals.get(k)
                if not v:
                    continue
                start, count, last_start, last_count = struct.unpack("<QQQQ", v)
                out["now"][(tree, None)] = count if start + win_ns > now_ns else 0
                for n, s_ in finished(k, start, count, last_start, last_count):
                    out["total"].append((tree, n, s_))
        return out

    def window_used(self, loginuid: int, ses: int) -> dict:
        """Lo que tocó en cada árbol la sesión de una ventana que se cierra: {árbol: ficheros}. Se borra al leerlo."""
        names = {i: t for t, i in self.trees.items()}
        out: dict = {}
        if getattr(self, "vwinused", None) is None:
            return out
        for k, v in b.map_items(self.vwinused, 16, 8, limit=1024).items():
            lu, s_, tree, _pad = struct.unpack("<IIII", k)
            if (lu, s_) != (int(loginuid) & 0xFFFFFFFF, int(ses) & 0xFFFFFFFF):
                continue
            n = struct.unpack("<Q", v)[0]
            out[names.get(tree, "?")] = out.get(names.get(tree, "?"), 0) + n
            b.map_delete(self.vwinused, k)
        return out

    def attempts(self) -> list[dict]:
        """[{uid, tree, n (negados nuevos), budget, window_s}]"""
        names = {i: t for t, i in self.trees.items()}
        out = []
        items = b.map_items(self.vbraked, 8, 8, limit=1024)
        counts = None   # lo que llegó a hacer cada cuenta en su ventana (vcount), leído una vez
        for k in [k for k in self.seen if k not in items]:
            self.seen.pop(k, None)
        for k, v in items.items():
            n = struct.unpack("<Q", v)[0]
            old = self.seen.get(k, 0)
            new = n - old if n >= old else n
            if new <= 0:
                continue
            self.seen[k] = n
            key = struct.unpack("<Q", k)[0]
            tree = names.get(key & 0xFFFFFFFF, "?")
            if counts is None:
                try:
                    counts = b.map_items(self.vcount, 8, 32, limit=4096) if getattr(self, "vcount", None) else {}
                except OSError:
                    counts = {}
            cur = counts.get(k)
            reached = struct.unpack_from("<QQ", cur)[1] if cur and len(cur) >= 16 else None
            out.append({"uid": key >> 32, "tree": tree, "n": new,
                        "budget": self._budget_of(tree, key >> 32), "window_s": getattr(self, "window_s", None),
                        **({"reached": int(reached)} if reached else {})})
        return out

    def _budget_of(self, tree: str, uid: int | None = None):
        """El presupuesto de esa cuenta en ese árbol: el propio del árbol, lo aprendido de ella o el general."""
        own = (getattr(self, "budgets", None) or {}).get(tree)
        learned = (getattr(self, "actor_budgets", None) or {}).get((tree, int(uid))) if uid is not None else None
        return learned or own or getattr(self, "budget", None)

    def stops(self) -> list[dict]:
        """[{uid, tree, pid, comm, n (veces nuevas), budget, window_s}]: los procesos detenidos por escribir por una
        proyección compartida pasado el presupuesto (vstop). Una entrada que vuelve con menos, de nuevo."""
        names = {i: t for t, i in self.trees.items()}
        seen = self.__dict__.setdefault("stop_seen", {})
        items = b.map_items(self.vstop, 8, VT_STOP_VALUE, limit=VT_STOP_MAX) \
            if getattr(self, "vstop", None) is not None else {}
        out, live = [], set()
        for k, v in items.items():
            who, n = struct.unpack_from("<QQ", v)
            birth, until, sig = struct.unpack_from("<QQQ", v, 32)
            sk = (k, birth)   # un pid reutilizado es otro proceso
            live.add(sk)
            old = seen.get(sk, 0)
            new = n - old if n >= old else n
            if new <= 0:
                continue
            seen[sk] = n
            pid = struct.unpack_from("<I", k)[0]
            tree = names.get(who & 0xFFFFFFFF, "?")
            out.append({"uid": who >> 32, "tree": tree, "pid": pid, "birth": birth, "until": until, "sig": int(sig),
                        "comm": v[16:32].split(b"\0", 1)[0].decode("utf-8", "replace"), "n": new,
                        "budget": self._budget_of(tree, who >> 32), "window_s": getattr(self, "window_s", None)})
        for sk in [sk for sk in seen if sk not in live]:
            seen.pop(sk, None)
        return out

    def close(self) -> None:
        with self._live_lock():      # la pasada de lo vivo, en su hilo: ni a mitad de una escritura ni después
            self._closed = True
            fds, self.fds = self.fds, []
            links = [*(getattr(self, "named", None) or {}).values(), getattr(self, "waker", None)]
            b.close_fds(fds, links=[fd for fd in links if fd in fds])


SNAP_KEEP = 24
SNAP_DIR = ".arx-snapshots"
SNAP_MIN_FREE = 0.10      # con menos del 10 % libre no se hace ninguna (una instantánea no puede llenar el disco)


def _mount_of(path: str, mountinfo: str = "/proc/self/mountinfo") -> tuple[str, str, str] | None:
    """(punto de montaje, tipo, origen) del montaje que contiene `path` (el más largo)."""
    best = None
    try:
        with open(mountinfo, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                left, sep, right = line.partition(" - ")
                parts, rest = left.split(), right.split()
                if not sep or len(parts) < 5 or len(rest) < 2:
                    continue
                mnt = parts[4].replace("\\040", " ")
                if (path == mnt or path.startswith(mnt.rstrip("/") + "/")) and (best is None or len(mnt) > len(best[0])):
                    best = (mnt, rest[0], rest[1])
    except OSError:
        return None
    return best


def snapshot_tree(tree: str, run=None, stamp: str | None = None, mountinfo: str = "/proc/self/mountinfo") -> dict:
    """Revisión de L1 (punto 5c): una instantánea de solo lectura del árbol si su sistema de ficheros lo permite sin
    copiar (un subvolumen de btrfs, un dataset de ZFS), y las de Arx más viejas que las SNAP_KEEP últimas, fuera.
    {ok, how, name | why}. Un ext4 o un XFS no tienen instantáneas: se dice."""
    import subprocess
    run = run or (lambda cmd: runcmd.run(cmd, capture_output=True, text=True, timeout=120))
    stamp = stamp or time.strftime("%Y%m%dT%H%M%S", time.gmtime())
    m = _mount_of(tree, mountinfo)
    if m is None:
        return {"ok": False, "why": "mount"}
    mnt, fstype, source = m
    import re
    try:
        vfs = os.statvfs(tree)
        if vfs.f_blocks and vfs.f_bavail / vfs.f_blocks < SNAP_MIN_FREE:
            return {"ok": False, "why": "less than 10% free"}
    except OSError:
        return {"ok": False, "why": "statvfs"}
    try:
        if fstype == "btrfs":
            if run(["btrfs", "subvolume", "show", tree]).returncode != 0:
                return {"ok": False, "why": "btrfs: not a subvolume"}
            base = os.path.join(os.path.dirname(tree.rstrip("/")) or "/", SNAP_DIR)
            os.makedirs(base, mode=0o700, exist_ok=True)
            prefix = os.path.basename(tree.rstrip("/")) + "-"
            name = os.path.join(base, prefix + stamp)
            if run(["btrfs", "subvolume", "snapshot", "-r", tree, name]).returncode != 0:
                return {"ok": False, "why": "btrfs snapshot failed"}
            mine = re.compile(re.escape(prefix) + r"\d{8}T\d{6}")   # solo las de Arx, por su nombre exacto
            old = sorted(n for n in os.listdir(base) if mine.fullmatch(n))[:-SNAP_KEEP]
            for n in old:
                run(["btrfs", "subvolume", "delete", os.path.join(base, n)])
            return {"ok": True, "how": "btrfs", "name": name}
        if fstype == "zfs" and mnt == tree.rstrip("/"):
            name = f"{source}@arx-{stamp}"
            if run(["zfs", "snapshot", name]).returncode != 0:
                return {"ok": False, "why": "zfs snapshot failed"}
            r = run(["zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-s", "creation", "-d", "1", source])
            pat = re.compile(re.escape(f"{source}@arx-") + r"\d{8}T\d{6}")
            mine = [n for n in (r.stdout or "").split() if pat.fullmatch(n)]
            for n in mine[:-SNAP_KEEP]:
                run(["zfs", "destroy", n])
            return {"ok": True, "how": "zfs", "name": name}
    except (OSError, subprocess.SubprocessError) as e:
        return {"ok": False, "why": type(e).__name__}
    return {"ok": False, "why": f"{fstype}: no snapshots without copying"}


PIN_GUARD = {"pin_unlink": ("bpf_lsm_inode_unlink", (0,)), "pin_rename": ("bpf_lsm_inode_rename", (0, 2)),
             "pin_mapfd": ("bpf_lsm_bpf_map", None)}


def pin_guard_program(off: dict, fds: dict, dirs) -> bytes:
    """Revisión de L1 (#11): mientras el gate vive, nadie que no sea Arx (_arx_itself) borra ni renombra lo clavado en su
    directorio de bpffs (inode_unlink, inode_rename: el directorio de origen o de destino) ni pide un descriptor de sus
    mapas clavados (bpf_map, con el id del mapa: BPF_OBJ_GET no pasa por el gancho bpf de modguard). Se apunta por
    tgid en `pindeny` (el gate lo convierte en self_tamper). `dirs`: los argumentos que son el directorio, o None para
    bpf_map."""
    out = [b.mov_reg(6, 1)]
    if dirs is None:
        out += [b.ldx_dw(2, 6, 0), ("jeq_imm", 2, 0, "allow"), b.ldx_w(3, 2, off["map_id"]), b.stx_w(10, 3, -4),
                b.ld_map_fd(1, fds["pinids"]), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, "check"), ("ja", "allow")]
    else:
        for i, a in enumerate(dirs):
            out += [b.ldx_dw(2, 6, 8 * a), ("jeq_imm", 2, 0, f"d{i}"),
                    b.ldx_dw(3, 2, off["i_ino"]), b.stx_dw(10, 3, -16),
                    b.ldx_dw(3, 2, off["i_sb"]), ("jeq_imm", 3, 0, f"d{i}"), b.ldx_w(3, 3, off["s_dev"]),
                    b.stx_dw(10, 3, -8),
                    b.ld_map_fd(1, fds["pindir"]), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
                    ("jne_imm", 0, 0, "check"), f"d{i}"]
        out += [("ja", "allow")]
    out += ["check",
            *_arx_itself(off, fds, -56, "allow"),
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -28),
            b.ld_map_fd(1, fds["pindeny"]), b.mov_reg(2, 10), b.add_imm(2, -28), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "first"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "deny"),
            "first", b.st_dw(10, -40, 1),
            b.ld_map_fd(1, fds["pindeny"]), b.mov_reg(2, 10), b.add_imm(2, -28), b.mov_reg(3, 10), b.add_imm(3, -40),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
            "deny", *(kept.refuse([b.mov_imm(0, -b.EPERM)], kept.PINS) if "heir" in kept.fds()
                      else kept.only_alive([b.mov_imm(0, -b.EPERM)])),
            "allow", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(out)


def agent_free_program(fds: dict) -> bytes:
    """sk_free_security(sk): el socket se libera; su marca, fuera (otro socket puede nacer en la misma dirección)."""
    return b.assemble([b.ldx_dw(2, 1, 0), b.stx_dw(10, 2, CK),
                       b.ld_map_fd(1, fds["agents"]), b.mov_reg(2, 10), b.add_imm(2, CK),
                       b.call(b.HELPER_MAP_DELETE) if hasattr(b, "HELPER_MAP_DELETE") else b.call(3),
                       b.mov_imm(0, 0), b.exit_()])


def exe_changed_program(off: dict, fds: dict, arg: int) -> bytes:
    """Root va a cambiar los metadatos de un fichero (`arg`: qué argumento del gancho es su dentry): si está en `exempt` o
    en `fcaps`, sale de los dos aquí mismo, antes del cambio, y se cuenta en `exe_changes` para que el gate lo compruebe
    otra vez (ShieldMaps.changes). Primero se cuenta: lo que el gate estuviera escribiendo se vuelve a mirar. Solo root: el
    gancho va antes que la comprobación de permisos, y un chmod que se va a negar no quita nada."""
    out = [b.ldx_dw(6, 1, 8 * arg), ("jeq_imm", 6, 0, "out"), b.ldx_dw(6, 6, off["d_inode"]), ("jeq_imm", 6, 0, "out"),
           b.call(b.HELPER_UID_GID), ("jne32_imm", 0, 0, "out"),
           *inode_key(off, 6, EK, "out"), b.mov_imm(7, 0)]
    maps = [m for m in ("exempt", "fcaps") if m in fds]
    for bit, m in enumerate(maps):
        out += [b.ld_map_fd(1, fds[m]), b.mov_reg(2, 10), b.add_imm(2, EK), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, f"no{bit}"), _or_imm(7, 1 << bit), f"no{bit}"]
    out += [("jeq_imm", 7, 0, "out"),
            b.st_w(10, -4, 0), b.ld_map_fd(1, fds["exe_changes"]), b.mov_reg(2, 10), b.add_imm(2, -4),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "gone"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), "gone"]
    for m in maps:
        out += [b.ld_map_fd(1, fds[m]), b.mov_reg(2, 10), b.add_imm(2, EK), b.call(b.HELPER_MAP_DELETE)]
    return b.assemble([*out, "out", b.mov_imm(0, 0), b.exit_()])


def agent_check(fds: dict, sock_reg: int, yes: str) -> list:
    """Para el filtro de agente de kguard: ¿ese socket que escucha está marcado? Usa r0-r2."""
    if "agents" not in fds:
        return []
    return [b.stx_dw(10, sock_reg, CK), b.ld_map_fd(1, fds["agents"]), b.mov_reg(2, 10), b.add_imm(2, CK),
            b.call(b.HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, yes)]


# ── el linaje (tracepoints: sin LSM) ─────────────────────────────────────────
ESC_VALUE = 32            # ktime, cgroup de origen, raíz (ino), n


def _raw_load(insns: bytes, name: bytes) -> int:
    """Un programa BPF_PROG_TYPE_RAW_TRACEPOINT (4.17+): no depende del LSM bpf."""
    return b.prog_load(insns, 0, name, 0, BPF_PROG_TYPE_RAW_TRACEPOINT, 0, lic=b"GPL")[0]


def _raw_attach(prog_fd: int, tp: str) -> int:
    name = ctypes.create_string_buffer(tp.encode())
    return b._sys(b.BPF_RAW_TRACEPOINT_OPEN, b._attr([(0, "Q", ctypes.addressof(name)), (8, "I", prog_fd)]))


def _pr(dst: int, size: int, base_reg: int, field_off: int) -> list:
    """probe_read de `size` bytes desde base_reg + field_off a la pila. r0 = 0 si bien. Usa r1-r3."""
    return [b.mov_reg(3, base_reg), b.add_imm(3, field_off), b.mov_reg(1, 10), b.add_imm(1, dst), b.mov_imm(2, size),
            b.call(HELPER_PROBE_READ_KERNEL)]


# pila de los programas del linaje
L_CPID, L_CTGID, L_PPID, L_PTGID = -4, -8, -12, -16
L_VAL, L_V2 = -32, -24       # 16 bytes de valor (marca: id/cgroup, nacimiento)
L_PTR = -40
L_TMP = -48
L_BIRTH = -56
L_CRED = -64                 # 8 bytes de valor de credexp
L_U = -80                    # los 4 uid de una cred (16 bytes)
L_CNT = -120                 # la clave de lineage_cnt (4 bytes; el exec usa hasta -112)


def _cred_val(cred_ptr_slot: int, off: dict, tag: str) -> list:
    """[L_CRED] = {rootish, euid} de la cred cuya dirección está en la pila (probe_read: en un tracepoint). Usa r0-r3 y
    r9 (la dirección, que sobrevive a las llamadas)."""
    out = [b.ldx_dw(9, 10, cred_ptr_slot)]
    for i, f in enumerate(("cred_uid", "cred_euid", "cred_suid", "cred_fsuid")):
        out += [b.st_w(10, L_U + 4 * i, -1), *_pr(L_U + 4 * i, 4, 9, off[f])]
    out += [b.mov_imm(3, 0)]
    for i in range(4):
        out += [b.ldx_w(2, 10, L_U + 4 * i), ("jne_imm", 2, 0, f"{tag}_n{i}"), b.mov_imm(3, 1), f"{tag}_n{i}"]
    out += [b.ldx_w(2, 10, L_U + 4), _lsh(2, 32), b.insn(0x4F, 3, 2), b.stx_dw(10, 3, L_CRED)]
    return out


def fork_program(off: dict, fds: dict) -> bytes:
    """sched_process_fork(parent, child), ANTES de que el hijo corra: hereda la identidad legítima (credexp, por hilo) y
    las marcas de retención y de contenedor (por proceso, con el nacimiento del padre comprobado: un pid reutilizado no
    hereda la marca de un muerto)."""
    out = [b.mov_reg(6, 1), b.ldx_dw(7, 6, 0), b.ldx_dw(8, 6, 8),            # r7 = padre, r8 = hijo
           b.st_w(10, L_CPID, 0), b.st_w(10, L_CTGID, 0), b.st_w(10, L_PPID, 0), b.st_w(10, L_PTGID, 0),
           *_pr(L_CPID, 4, 8, off["task_pid"]), *_pr(L_CTGID, 4, 8, off["tgid"]),
           *_pr(L_PPID, 4, 7, off["task_pid"]), *_pr(L_PTGID, 4, 7, off["tgid"])]
    if "credexp" in fds:
        out += [b.st_w(10, L_TMP, 0), b.ld_map_fd(1, fds["shield_state"]), b.mov_reg(2, 10), b.add_imm(2, L_TMP),
                b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "f_marks"), b.ldx_dw(1, 0, 0),
                ("jeq_imm", 1, 0, "f_marks"),                                # sin armar: ni entradas (revisión, #1)
                b.stx_dw(10, 1, L_BIRTH),                                    # [L_BIRTH] = el instante de armar
                b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_PPID), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "f_tofu"), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, L_CRED), ("ja", "f_child"),
                "f_tofu",                                                    # el padre no tenía: lo que tiene ahora,
                b.st_dw(10, L_TMP, 0), *_pr(L_TMP, 8, 7, off["start_boottime"]),   # solo si nació antes de armar (#12)
                b.ldx_dw(1, 10, L_TMP), b.ldx_dw(2, 10, L_BIRTH), ("jgt_reg", 1, 2, "f_marks"),
                b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 7, off["real_cred"]), ("jne_imm", 0, 0, "f_marks"),
                *_cred_val(L_PTR, off, "fc"),
                b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_PPID), b.mov_reg(3, 10),
                b.add_imm(3, L_CRED), b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE),
                "f_child",
                b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_CPID), b.mov_reg(3, 10),
                b.add_imm(3, L_CRED), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE)]
    out += ["f_marks",
            b.ldx_w(1, 10, L_CTGID), b.ldx_w(2, 10, L_PTGID), ("jeq_reg", 1, 2, "f_out"),   # un hilo: misma marca
            # el nacimiento del padre (su líder) y el del hijo
            b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 7, off["group_leader"]),
            b.ldx_dw(4, 10, L_PTR), b.st_dw(10, L_TMP, 0), *_pr(L_TMP, 8, 4, off["start_boottime"]),
            b.st_dw(10, L_BIRTH, 0), *_pr(L_BIRTH, 8, 8, off["start_boottime"])]
    if "kids" in fds:   # 0.1.2: lo que lanza el PID 1, con su nacimiento. Quien lo lanza es quien hace el fork
        out += [b.ldx_w(1, 10, L_PTGID), ("jne_imm", 1, 1, "f_kids"),
                b.ld_map_fd(1, fds["kids"]), b.mov_reg(2, 10), b.add_imm(2, L_CTGID), b.mov_reg(3, 10),
                b.add_imm(3, L_BIRTH), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
                "f_kids"]
    for i, name in enumerate(("holds", "ctrs")):
        if name not in fds:
            continue
        out += [b.ld_map_fd(1, fds[name]), b.mov_reg(2, 10), b.add_imm(2, L_PTGID), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, f"f_m{i}"),
                # la marca de un muerto no se hereda (las que pone Arx a mano llevan 0: no se sabe el nacimiento en ns
                # desde /proc, y el gate las quita en cuanto ese proceso ya no existe)
                b.ldx_dw(1, 0, 8), ("jeq_imm", 1, 0, f"f_ok{i}"), *_birth_ne(L_TMP, f"f_m{i}", f"f_b{i}"),
                f"f_ok{i}",
                b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, L_VAL), b.ldx_dw(1, 10, L_BIRTH), b.stx_dw(10, 1, L_V2),
                b.ld_map_fd(1, fds[name]), b.mov_reg(2, 10), b.add_imm(2, L_CTGID), b.mov_reg(3, 10),
                b.add_imm(3, L_VAL), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
                *_count_failed(fds, i, f"f_m{i}"),
                f"f_m{i}"]
    return b.assemble(out + ["f_out", b.mov_imm(0, 0), b.exit_()])


LCNT = ("holds_full", "ctrs_full")
TICKS = 1 << 63          # un nacimiento en ticks de /proc (sembrado por el gate), no en ns del núcleo


def _ns_per_tick() -> int:
    try:
        hz = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError, AttributeError):
        hz = 100
    return 1_000_000_000 // (hz if hz and 1_000_000_000 % hz == 0 else 100)


def _birth_ne(cur_slot: int, ne: str, tag: str) -> list:
    """r1 = el nacimiento apuntado en una marca; [cur_slot] = el de la tarea (ns desde el arranque). Si no es el mismo,
    a `ne`. Una marca sembrada desde /proc (revisión de L1, #11) lleva TICKS y los ticks de /proc/<pid>/stat: se
    compara con ns / (ns por tick), la misma división que hace el núcleo para /proc. Usa r1-r2 (no r0)."""
    return [b.mov_reg(2, 1), b.rsh_imm(2, 63), ("jeq_imm", 2, 0, f"{tag}_ns"),
            _lsh(1, 1), b.rsh_imm(1, 1), b.ldx_dw(2, 10, cur_slot), b.insn(0x37, 2, 0, 0, _ns_per_tick()),
            ("jne_reg", 1, 2, ne), ("ja", f"{tag}_ok"),
            f"{tag}_ns", b.ldx_dw(2, 10, cur_slot), ("jne_reg", 1, 2, ne),
            f"{tag}_ok"]


def _count_failed(fds: dict, slot: int, done: str) -> list:
    """Tras un map_update: si falló (el mapa lleno), lineage_cnt[slot] += 1 (revisión de L1, #22). Usa r1-r2 y
    [L_CNT]; salta a `done`."""
    if "lineage_cnt" not in fds:
        return []
    return [("jeq_imm", 0, 0, done), b.st_w(10, L_CNT, slot), b.ld_map_fd(1, fds["lineage_cnt"]), b.mov_reg(2, 10),
            b.add_imm(2, L_CNT), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, done), b.mov_imm(1, 1),
            b.atomic_add_dw(0, 1, 0)]


def exit_program(off: dict, fds: dict) -> bytes:
    """sched_process_exit(p): su identidad legítima, fuera (por hilo). Las marcas por proceso las limpia el gate: el
    líder puede salir antes que sus hilos y una marca quitada antes de tiempo dejaría escapar a lo que lancen."""
    pend = [b.ld_map_fd(1, fds["pending"]), b.mov_reg(2, 10), b.add_imm(2, L_CPID), b.call(3)] \
        if "pending" in fds else []
    return b.assemble([b.mov_reg(6, 1), b.ldx_dw(7, 6, 0), b.st_w(10, L_CPID, 0),
                       *_pr(L_CPID, 4, 7, off["task_pid"]),
                       b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_CPID), b.call(3),
                       *pend, b.mov_imm(0, 0), b.exit_()])


def exec_program(off: dict, fds: dict) -> bytes:
    """sched_process_exec(p, …), en el proceso que acaba de ejecutar: ¿está confinado? (un espacio de pids que no es el
    inicial, o una raíz que no es la del host: un contenedor o un chroot). Si lo está y no tiene marca, la recibe (con el
    cgroup en el que ejecutó: el de su contenedor). Si la tiene y ejecuta con la raíz del HOST, salió: con el espacio de
    pids del host (nivel 0) es el escape completo de un contenedor con hostPID o privilegiado (`nsenter -t 1 -m`); con
    el suyo, montó el disco del host y entró en él (`mount /dev/sda1 /mnt; chroot /mnt`). Un espacio de pids no se puede
    dejar hacia arriba con setns (pid_namespaces(7)): desde uno propio, el escape pasa por la raíz del host o por un
    proceso que lanza el núcleo (release_agent, core_pattern), que no hereda nada y ve ctrescape. Se apunta (mapa
    `escapes`, con su contador y el nivel): eso no espera al barrido."""
    st = fds["lineage_state"]
    move = []
    if "credexp" in fds:
        # revisión de L1 (#14): exec desde un hilo que no lidera: de_thread le da el pid del líder (old_pid = el suyo de
        # antes) ANTES de bprm_committing_creds, así que el rastreador del exec ya escribió la identidad nueva (la de un
        # set-uid, root) en la entrada del pid nuevo. Aquí solo se quita la vieja (no queda huérfana) y se copia como
        # mucho si el pid nuevo no tiene (BPF_NOEXIST): copiar encima dejaba un set-uid lanzado desde un hilo como
        # credencial falsificada (verificación de 5e578fe, ALTA 2)
        move = [b.ldx_dw(2, 6, 8), _lsh(2, 32), b.rsh_imm(2, 32), b.stx_w(10, 2, L_PPID),
                b.call(b.HELPER_PID_TGID), _lsh(0, 32), b.rsh_imm(0, 32), b.stx_w(10, 0, L_CPID),
                b.ldx_w(1, 10, L_PPID), b.ldx_w(2, 10, L_CPID), ("jeq_reg", 1, 2, "x_moved"),
                b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_PPID), b.call(b.HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "x_moved"), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, L_CRED),
                b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_CPID), b.mov_reg(3, 10),
                b.add_imm(3, L_CRED), b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE),       # BPF_NOEXIST
                b.ld_map_fd(1, fds["credexp"]), b.mov_reg(2, 10), b.add_imm(2, L_PPID), b.call(3),
                "x_moved"]
    out = [b.mov_reg(6, 1), *move, b.call(HELPER_CURRENT_TASK), b.mov_reg(7, 0),
           b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, L_CTGID),
           # nivel del espacio de pids: task->thread_pid->level
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 7, off["thread_pid"]), b.ldx_dw(4, 10, L_PTR),
           b.st_dw(10, L_TMP, 0), *_pr(L_TMP, 4, 4, off["pid_level"]), b.ldx_w(9, 10, L_TMP),   # r9 = nivel
           # la raíz: task->fs->root.{mnt->mnt_sb->s_dev, dentry->d_inode->i_ino}
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 7, off["task_fs"]), b.ldx_dw(8, 10, L_PTR),       # r8 = fs
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 8, off["fs_root"] + off["path_dentry"]), b.ldx_dw(4, 10, L_PTR),
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 4, off["d_inode"]), b.ldx_dw(4, 10, L_PTR),
           b.st_dw(10, L_VAL, 0), *_pr(L_VAL, 8, 4, off["i_ino"]),                                # [L_VAL] = ino raíz
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 8, off["fs_root"] + off["path_mnt"]), b.ldx_dw(4, 10, L_PTR),
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 4, off["vfs_sb"]), b.ldx_dw(4, 10, L_PTR),
           b.st_dw(10, L_V2, 0), *_pr(L_V2, 4, 4, off["s_dev"]),                                  # [L_V2] = dev raíz
           # lo del host: lineage_state[0] = ino de su raíz, [1] = su dispositivo
           b.st_w(10, L_PPID, 0), b.ld_map_fd(1, st), b.mov_reg(2, 10), b.add_imm(2, L_PPID),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "x_out"), b.ldx_dw(1, 0, 0), ("jeq_imm", 1, 0, "x_out"),
           b.mov_imm(8, 1),                                                                        # r8 = raíz ajena
           b.ldx_dw(2, 10, L_VAL), ("jne_reg", 1, 2, "x_judge"),
           b.st_w(10, L_PPID, 1), b.ld_map_fd(1, st), b.mov_reg(2, 10), b.add_imm(2, L_PPID),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "x_out"), b.ldx_dw(1, 0, 0),
           b.ldx_dw(2, 10, L_V2), ("jne_reg", 1, 2, "x_judge"),
           b.mov_imm(8, 0),                                                                        # la del host
           "x_judge",
           # el nacimiento de este proceso (su líder)
           b.st_dw(10, L_PTR, 0), *_pr(L_PTR, 8, 7, off["group_leader"]), b.ldx_dw(4, 10, L_PTR),
           b.st_dw(10, L_BIRTH, 0), *_pr(L_BIRTH, 8, 4, off["start_boottime"]),
           b.ld_map_fd(1, fds["ctrs"]), b.mov_reg(2, 10), b.add_imm(2, L_CTGID), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, "x_unmarked"),
           b.ldx_dw(1, 0, 8), *_birth_ne(L_BIRTH, "x_unmarked", "x_b"),                   # marca de un muerto
           ("jne_imm", 8, 0, "x_out"),                                                     # marcado y en su raíz
           # marcado y con la raíz del host: salió (nivel 0: escape completo; si no, el disco del host montado)
           b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, L_TMP),
           b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -112), b.ldx_dw(1, 10, L_TMP), b.stx_dw(10, 1, -104),
           b.ldx_dw(1, 10, L_VAL), b.stx_dw(10, 1, -96), b.stx_dw(10, 9, -88),
           b.ld_map_fd(1, fds["escapes"]), b.mov_reg(2, 10), b.add_imm(2, L_CTGID), b.mov_reg(3, 10),
           b.add_imm(3, -112), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
           b.st_w(10, L_PPID, 0), b.ld_map_fd(1, fds["esc_seq"]), b.mov_reg(2, 10), b.add_imm(2, L_PPID),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "x_out"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
           ("ja", "x_out"),
           "x_unmarked",
           # revisión de L1 (#11): se marca solo con una raíz ajena (un contenedor o un chroot). Un espacio de pids
           # propio sobre la raíz del host (PrivatePIDs= de systemd, unshare -p, bwrap) no es un contenedor: su
           # segundo exec se tomaba por «montó el disco del host»
           ("jeq_imm", 8, 0, "x_out"),
           "x_mark",
           b.call(HELPER_CURRENT_CGROUP), b.stx_dw(10, 0, L_VAL), b.ldx_dw(1, 10, L_BIRTH), b.stx_dw(10, 1, L_V2),
           b.ld_map_fd(1, fds["ctrs"]), b.mov_reg(2, 10), b.add_imm(2, L_CTGID), b.mov_reg(3, 10),
           b.add_imm(3, L_VAL), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
           *_count_failed(fds, 1, "x_out"),
           "x_out", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(out)


def lineage_offsets(btf: b.BTF) -> dict | None:
    """Los desplazamientos del linaje (los de kguard y los de aquí); None si falta algo."""
    from arx.modules import kguard
    off = {**kguard.offsets(btf), **offsets(btf)}
    need = ("task_pid", "tgid", "real_cred", "cred_uid", "cred_euid", "cred_suid", "cred_fsuid", "group_leader",
            "start_boottime", "thread_pid", "pid_level", "task_fs", "fs_root", "path_dentry", "path_mnt", "d_inode",
            "i_ino", "vfs_sb", "s_dev")
    return off if all(off.get(k) is not None for k in need) else None


def threads_max() -> int:
    try:
        with open("/proc/sys/kernel/threads-max", encoding="ascii", newline="\n") as f:
            return max(4096, int(f.read().strip()))
    except (OSError, ValueError):
        return 65536


def boottime_ns() -> int:
    return time.clock_gettime_ns(getattr(time, "CLOCK_BOOTTIME", 7))


# ── revisión de L1 (#11): lo que sobrevive a un reinicio del gate (bpffs) ─────
PIN_DIR = "/sys/fs/bpf/arx"
BPF_OBJ_PIN, BPF_OBJ_GET = 6, 7
LAYOUT = 1                        # lineage_state[3]: la forma de los mapas del linaje (si cambia, no se reutilizan)
LINEAGE_LINKS = ("fork", "exit", "exec")
TRACKER_LINKS = ("trk_exec", "trk_setuid", "trk_commit")


class PinStore:
    """Los mapas del linaje y los enlaces de sus rastreadores, clavados en bpffs: un reinicio o una actualización del
    gate no deja hueco (los rastreadores clavados siguen apuntando la identidad legítima de cada hilo mientras el gate
    no está, y el nuevo reutiliza los mismos mapas). Solo si /sys/fs/bpf es un bpffs montado. Mientras el gate vive, un
    programa LSM niega a quien no es Arx borrarlos, renombrarlos o pedir un descriptor de sus mapas (pin_guard)."""

    def __init__(self, base: str = PIN_DIR, mountinfo: str = "/proc/self/mountinfo", create: bool = True):
        self.base = base
        self.ok = self._bpffs(os.path.dirname(base), mountinfo)
        if self.ok and create:
            try:
                os.makedirs(base, mode=0o700, exist_ok=True)
            except OSError:
                self.ok = False
        if self.ok and create and not os.access(base, os.W_OK):
            self.ok = False   # un bpffs de solo lectura en este espacio de montaje (la unidad del gate): nada se clavaría

    @staticmethod
    def _bpffs(mnt: str, mountinfo: str) -> bool:
        try:
            with open(mountinfo, encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    left, sep, right = line.partition(" - ")
                    parts = left.split()
                    if sep and len(parts) >= 5 and parts[4] == mnt and right.split()[:1] == ["bpf"]:
                        return True
        except OSError:
            return False
        return False

    def path(self, name: str) -> str:
        return os.path.join(self.base, name)

    def exists(self, name: str) -> bool:
        return os.path.exists(self.path(name))

    def get(self, name: str) -> int | None:
        p = ctypes.create_string_buffer(os.fsencode(self.path(name)))
        try:
            return b._sys(BPF_OBJ_GET, b._attr([(0, "Q", ctypes.addressof(p)), (8, "I", 0), (12, "I", 0)]))
        except b.BpfError:
            return None

    def _pin(self, fd: int, path: str) -> None:
        p = ctypes.create_string_buffer(os.fsencode(path))
        b._sys(BPF_OBJ_PIN, b._attr([(0, "Q", ctypes.addressof(p)), (8, "I", fd)]))

    def pin(self, fd: int, name: str) -> bool:
        """Clava `fd` con ese nombre, sustituyendo lo que hubiera (al soltar el viejo, su enlace se desengancha: el nuevo
        ya está enganchado, así que no hay hueco). Primero a un nombre temporal y rename; si bpffs no lo admite, borrar
        y clavar. El temporal, sin punto: bpffs niega los nombres con punto (EPERM)."""
        final, tmp = self.path(name), self.path(f"{name}-new")
        try:
            if os.path.lexists(tmp):
                os.unlink(tmp)
            self._pin(fd, tmp)
            os.replace(tmp, final)
            return True
        except (b.BpfError, OSError):
            try:
                if os.path.lexists(tmp):
                    os.unlink(tmp)
                if os.path.lexists(final):
                    os.unlink(final)
                self._pin(fd, final)
                return True
            except (b.BpfError, OSError):
                return False

    def drop(self, name: str) -> None:
        try:
            os.unlink(self.path(name))
        except OSError:
            pass

    def clear(self) -> int:
        """Todo fuera (al desinstalar, o si el gate ya no los usa): los rastreadores clavados se desenganchan."""
        n = 0
        try:
            names = os.listdir(self.base)
        except OSError:
            return 0
        for name in names:
            try:
                os.unlink(os.path.join(self.base, name))
                n += 1
            except OSError:
                pass
        try:
            os.rmdir(self.base)
        except OSError:
            pass
        return n

    def dir_key(self) -> bytes | None:
        """La clave del directorio para pin_guard: (ino, dispositivo del núcleo) como en el núcleo."""
        try:
            st = os.stat(self.base)
        except OSError:
            return None
        return struct.pack("<QQ", st.st_ino, (os.major(st.st_dev) << 20) | os.minor(st.st_dev))


def pinned_maps() -> set[str]:
    """Dónde están clavados los mapas que un gate deja a su siguiente (también con el nombre de mientras se clava)."""
    from arx.modules import execscript, unitchain, unithome
    names = {*Lineage.MAPS, *execscript.Scripts.MAPS, *unithome.Homes.MAPS, *unitchain.MAPS}
    return {os.path.join(PIN_DIR, n + end) for n in names for end in ("", "-new")}


def _map_spec_ok(fd: int, kind: int, k: int, v: int, n: int, flags: int) -> bool:
    """¿Es ese mapa clavado como el que se crearía ahora? (tipo, tamaños, entradas, flags, de su fdinfo)."""
    from arx.modules import kguard
    info = kguard._fdinfo(fd)
    try:
        got_flags = int(str(info.get("map_flags", "0")), 0)
    except ValueError:
        return False
    return (info.get("map_type"), info.get("key_size"), info.get("value_size"), info.get("max_entries"), got_flags) \
        == (kind, k, v, n, flags)


def proc_ticks(pid: int, proc: str = "/proc") -> int | None:
    try:
        with open(f"{proc}/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def seed_containers(lin: "Lineage", proc: str = "/proc") -> int:
    """Revisión de L1 (#11): con los mapas recién creados (el primer arranque tras encender, o otra forma de mapas), lo
    que YA corre con una raíz ajena (un contenedor, un chroot) recibe su marca desde /proc, con su cgroup y su
    nacimiento en ticks: un proceso de un contenedor que existía antes de cargar también se ve salir. Devuelve
    cuántos."""
    try:
        host = os.stat("/")
    except OSError:
        return 0
    n = 0
    try:
        pids = [int(p) for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return 0
    for pid in pids:
        if pid <= 2 or n >= MARKS_MAX // 2:
            continue
        try:
            st = fusefence.proc_stat(f"{proc}/{pid}/root")
        except OSError:
            continue
        if (st.st_ino, st.st_dev) == (host.st_ino, host.st_dev):
            continue
        ticks = proc_ticks(pid, proc)
        if ticks is None:
            continue
        cg = 0
        try:
            with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
                path = next((ln[3:].strip() for ln in f if ln.startswith("0::")), "")
            cg = (b.cgroup_id(path) or 0) if path else 0
        except OSError:
            pass
        try:
            b._elem(b.BPF_MAP_UPDATE_ELEM, lin.ctrs_fd, struct.pack("<I", pid), struct.pack("<QQ", cg, TICKS | ticks),
                    1)   # BPF_NOEXIST: lo que el núcleo ya marcó, con su nacimiento en ns, se queda
            n += 1
        except (b.BpfError, OSError):
            pass
    return n


# ── revisión de L1 (punto 5b): el root que ya había al armar credforge ─────────
ELEVATION_LOGGERS = ("pkexec", "doas", "sudo", "sudo-rs", "su", "run0")   # los que ejecutan en el sitio y lo apuntan
UNEXPLAINED_MAX = 32
SETTLE_S = 0.05             # entre leer las identidades de /proc y volver a mirar las que se escribieron (Lineage.reconcile)


def _proc_ids(pid: int, proc: str = "/proc") -> tuple | None:
    """(uids (real, efectivo, guardado, fs), ppid) de /proc/<pid>/status; None si no se puede leer."""
    uids, ppid = None, None
    try:
        with open(f"{proc}/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uids = tuple(int(x) for x in line.split()[1:5])
                elif line.startswith("PPid:"):
                    ppid = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return (uids, ppid) if uids and ppid is not None else None


def _numbers(path: str) -> list[int]:
    try:
        return [int(n) for n in os.listdir(path) if n.isdigit()]
    except OSError:
        return []


def _thread_uids(proc: str, pid: int, tid: int) -> tuple | None:
    got = _proc_ids(tid, f"{proc}/{pid}/task")
    return got[0] if got is not None else None


def _identity_value(uids: tuple) -> bytes:
    """Lo que apuntan los rastreadores en `credexp` (_cred_val): ¿alguno de los cuatro uid es 0?, y el efectivo."""
    return struct.pack("<II", int(0 in uids), uids[1])


def _exe_of(proc: str, pid: int) -> str:
    try:
        return os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return "?"


def _setuid_root_file(path: str) -> bool:
    """¿Es un set-uid de root que solo root pudo poner ahí? (dueño 0, bit S_ISUID, sin escritura de grupo u otros)"""
    try:
        st = fusefence.proc_stat(path)
    except OSError:
        return False
    return st.st_uid == 0 and bool(st.st_mode & stat.S_ISUID) and not st.st_mode & 0o022


def _journal_elevation(pid: int, run=None) -> bool:
    """¿Dejó el journal constancia de una elevación con ese pid? (pkexec y doas ejecutan la orden en el mismo proceso y
    lo apuntan; sudo y su, con su pid)."""
    import subprocess
    run = run or runcmd.run
    for ident in ELEVATION_LOGGERS:
        try:
            r = run(["journalctl", "-q", "--no-pager", "-o", "cat", "-n", "1", f"_PID={pid}",
                     f"SYSLOG_IDENTIFIER={ident}"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            return False
        if (r.stdout or "").strip():
            return True
    return False


def unexplained_root(proc: str = "/proc", journal=_journal_elevation) -> list[dict]:
    """Revisión de L1 (punto 5b): al armar credforge sin continuidad (primera carga, otra forma de mapas), lo que YA corre
    con root se toma como legítimo (TOFU). Aquí se mira de dónde salió: subir de una cuenta a root solo lo explica un
    set-uid de root (sudo, su, passwd), un padre root (servicios, sshd, cron, contenedores) o una elevación que el
    journal apuntó con ese pid (pkexec, doas). Lo demás (un root cuyo padre no es root, desde un programa que no es
    set-uid y sin rastro) es lo que deja un exploit del núcleo: aviso medio, nunca se niega. [{pid, exe, parent, ...}]"""
    table: dict[int, tuple] = {}
    try:
        pids = [int(p) for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return []
    for pid in pids:
        got = _proc_ids(pid, proc)
        if got is not None:
            table[pid] = got
    out = []
    for pid, (uids, ppid) in table.items():
        if 0 not in uids or pid <= 2 or ppid in (0, 2):
            continue   # sin root, init, o un hilo del núcleo y lo que lanza (modprobe, core_pattern)
        parent = table.get(ppid)
        if parent is None or 0 in parent[0]:
            continue   # su padre es root (o ya no está: no se acusa a nadie sin saber)
        try:
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue   # sin ejecutable legible: un hilo del núcleo o ya terminó
        if _setuid_root_file(exe) or journal(pid):
            continue
        try:
            pexe = os.readlink(f"{proc}/{ppid}/exe").removesuffix(" (deleted)")
        except OSError:
            pexe = ""
        out.append({"pid": pid, "exe": exe, "uids": list(uids), "ppid": ppid, "parent_exe": pexe,
                    "parent_uid": parent[0][0], "birth": proc_ticks(pid, proc)})
        if len(out) >= UNEXPLAINED_MAX:
            break
    return out


def root_unexplained_finding(e: dict) -> dict:
    """El hallazgo (medio, sin acción automática) de un root de antes de armar que no se explica."""
    exe = str(e.get("exe") or "?")
    return {"sev": "med", "kind": "root_unexplained", "set": "root_unexplained", "item": exe,
            "detail": tr("{exe} (pid {pid}) was already running as root when the kernel shield armed, and nothing "
                         "explains it: its parent {parent} (uid {uid}) is not root, it is not a set-uid program and no "
                         "elevation was logged", exe=exe, pid=e.get("pid"), parent=e.get("parent_exe") or "?",
                         uid=e.get("parent_uid")),
            "why": tr("a root obtained before Arx was watching (a kernel exploit, a backdoor) keeps it: from now on it "
                      "counts as legitimate. Look at it; if it is a tool of yours that elevates without logging it: arx "
                      "accept"),
            "target": {"pid": e.get("pid"), "exe": exe, "ppid": e.get("ppid"), "uids": e.get("uids"),
                       **({"births": {str(e["pid"]): e["birth"]}} if e.get("birth") is not None else {})},
            "fp_key": f"root_unexplained|{exe}|{e.get('parent_exe')}"}


PROC_PID_INIT_INO = 0xEFFFFFFC   # el número del espacio de pids inicial (include/linux/proc_ns.h): fijo


def nested_pidns(path: str = "/proc/self/ns/pid") -> bool:
    """¿Corre Arx en un espacio de pids que no es el inicial (dentro de un contenedor)? Entonces los pids que da el
    núcleo (los del espacio inicial) no son los que ve en su /proc: el linaje no puede ligar lo que marca con lo que ve."""
    try:
        return os.stat(path).st_ino != PROC_PID_INIT_INO
    except OSError:
        return False


def host_root() -> tuple[int, int] | None:
    """(ino, dispositivo del núcleo) de la raíz del host, vista desde aquí (el gate corre en la raíz del host)."""
    from arx.modules import kguard
    try:
        st = os.stat("/")
    except OSError:
        return None
    dev = kguard.sb_dev("/")
    return (st.st_ino, dev) if dev is not None else None


class Lineage:
    """Los mapas que se heredan en cada fork y sus tres tracepoints. Construirlo puede lanzar BpfError (sin BTF, sin
    raw tracepoints). Funciona sin el LSM bpf; con él, kguard comparte `credexp` y `shield_state` (credforge)."""

    MAPS = {   # nombre → (atributo, clave, valor, entradas o None = según threads-max, flags, tipo, nombre en el núcleo)
        "credexp": ("credexp_fd", 4, 8, None, BPF_F_NO_PREALLOC, b.BPF_MAP_TYPE_HASH, b"arx_ks_credexp"),
        "holds": ("holds_fd", 4, 16, MARKS_MAX, BPF_F_NO_PREALLOC, b.BPF_MAP_TYPE_HASH, b"arx_ks_holds"),
        "ctrs": ("ctrs_fd", 4, 16, MARKS_MAX, BPF_F_NO_PREALLOC, b.BPF_MAP_TYPE_HASH, b"arx_ks_ctrs"),
        "escapes": ("escapes_fd", 4, ESC_VALUE, 1024, 0, 9, b"arx_ks_escapes"),
        "esc_seq": ("esc_seq_fd", 4, 8, 1, 0, b.BPF_MAP_TYPE_ARRAY, b"arx_ks_escseq"),
        "shield_state": ("state_fd", 4, 8, 4, 0, b.BPF_MAP_TYPE_ARRAY, b"arx_ks_state"),
        "lineage_state": ("lstate_fd", 4, 8, 4, 0, b.BPF_MAP_TYPE_ARRAY, b"arx_ks_lstate"),
        # revisión de L1 (#22): lo que no cupo (marcas de retención o de contenedor con su mapa lleno), contado
        "lineage_cnt": ("lcnt_fd", 4, 8, len(LCNT), 0, b.BPF_MAP_TYPE_ARRAY, b"arx_ks_lcnt"),
        # revisión de L1 (#15): la identidad de un setuid que el gancho dejó pasar, hasta que su cred se aplica
        "pending": ("pending_fd", 4, 16, 4096, 0, 9, b"arx_ks_pending"),
        # los procesos que lanzó el PID 1 (los servicios y el gestor de cada sesión): su tgid y su nacimiento. LRU: quedan
        # los últimos, también los que ya terminaron
        "kids": ("kids_fd", 4, 8, 4096, 0, 9, b"arx_ks_kids"),
    }
    ADDED = ("kids",)   # los que un gate anterior no clavó: se crean, sin soltar los demás

    def __init__(self, btf_path: str = b.BTF_PATH, store: PinStore | None = None):
        self.btf_path = btf_path
        self.off = lineage_offsets(self._btf())
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks what the lineage needs"))
        self.fds: list[int] = []
        self.loaded: dict[str, bool] = {}
        self.why: dict[str, str] = {}
        # dentro de un contenedor con su propio espacio de pids, los pids del núcleo no son los de su /proc: sin la
        # raíz del host el programa del exec no marca nada (ni da escapes falsos de los procesos de su contenedor),
        # y la retención no marca pids que serían de otros (hold_mark). Tampoco se clava nada en un bpffs que no es
        # el del host
        self.nested = nested_pidns()
        self.store = store if store is not None and store.ok and not self.nested else None
        if store is not None and not store.ok and not self.nested:
            # verificación de 5e578fe (ALTA 1): sin poder clavar (bpffs sin montar o de solo lectura), se dice
            self.why["pins"] = tr("could not pin the lineage in bpffs ({p}): a restart of the gate starts it afresh",
                                  p=store.base)
        self.reused = False
        self.continuous = False
        self.pinned = False
        self.seeded = 0
        self.prev_links: set[str] = set()
        self.fresh: list[str] = []        # los mapas nuevos de una reutilización (ADDED): faltan por clavar
        try:
            specs = self._specs()
            got = self._reuse(specs) if self.store is not None else None
            if got:
                for name, fd in got.items():
                    setattr(self, specs[name][0], fd)
                    self.fds.append(fd)
                for name in [n for n in specs if n not in got]:
                    attr, k, v, n, flags, kind, label = specs[name]
                    setattr(self, attr, self._map(k, v, n, label, kind=kind, flags=flags))
                    self.fresh.append(name)
                self.reused = True
            else:
                for name, (attr, k, v, n, flags, kind, label) in specs.items():
                    setattr(self, attr, self._map(k, v, n, label, kind=kind, flags=flags))
                b.map_update(self.lstate_fd, struct.pack("<I", 3), struct.pack("<Q", LAYOUT))
                if self.store is not None:
                    for name in TRACKER_LINKS:   # rastreadores clavados sobre los mapas viejos: fuera
                        self.store.drop(name)
            root = None if self.nested else host_root()
            if root:
                b.map_update(self.lstate_fd, struct.pack("<I", 0), struct.pack("<Q", root[0]))
                b.map_update(self.lstate_fd, struct.pack("<I", 1), struct.pack("<Q", root[1]))
            elif self.nested:
                self.why["containers"] = tr("Arx runs inside a container with its own pid namespace: the kernel's pids "
                                            "are not the ones it sees, so escapes and holds are left to the sweep")
            else:
                self.why["containers"] = tr("the host's root could not be read: escapes are left to the sweep")
            fds = self.fds_dict()
            links = {}
            for name, tp, build in (("fork", "sched_process_fork", fork_program),
                                    ("exit", "sched_process_exit", exit_program),
                                    ("exec", "sched_process_exec", exec_program)):
                try:
                    pfd = _raw_load(build(self.off, fds), f"arx_ks_{name}".encode())
                    self.fds.append(pfd)
                    links[name] = _raw_attach(pfd, tp)
                    self.fds.append(links[name])
                    self.loaded[name] = True
                except b.BpfError as e:
                    self.why[name] = str(e)[:300]
            if not self.loaded.get("fork"):
                raise b.BpfError(0, tr("the lineage could not load: {why}", why=self.why.get("fork", "?")[:200]))
            # continuidad: los mismos mapas y sus tres tracepoints clavados sin soltar desde el gate anterior
            self.continuous = self.reused and set(LINEAGE_LINKS) <= self.prev_links
            if self.store is not None:
                self.pinned = self._pin_all(specs, links)
            if not self.reused and root:
                self.seeded = seed_containers(self)
            self._load_scripts()
            self._load_homes()
            # revisión de L1 (#1): ya no se arma aquí. Lo arma KernelCover (arm) cuando el seguimiento del exec y el de
            # setuid están enganchados; hasta entonces el fork no crea identidades ni credforge juzga nada
            self.load_ns = 0
        except BaseException:
            self.close()
            raise
        self.last_esc = 0
        self.next_hold = 1

    def _btf(self) -> b.BTF:
        """El BTF de este núcleo."""
        return b.kernel_btf(self.btf_path)

    def _load_scripts(self) -> None:
        """0.1.2: qué guion corre cada proceso, dicho por el núcleo en el exec (execscript). Pide el LSM bpf; sin él, o si
        este núcleo no lo acepta, el resto del linaje sigue y se dice."""
        from arx.modules import execscript
        self.scripts = None
        if self.nested:
            self.why["scripts"] = tr("Arx runs inside a container with its own pid namespace")
            return
        try:
            if not hookmode.decides():
                raise b.BpfError(0, hookmode.why())
            off = execscript.offsets(self._btf())
            if off is None:
                raise b.BpfError(0, tr("this kernel's BTF lacks what telling which script runs needs"))
            self.scripts = execscript.Scripts(off, self.store)
            self.loaded["scripts"] = True
        except (OSError, ValueError) as e:
            self.why["scripts"] = str(e)[:300]

    def _load_homes(self) -> None:
        """0.1.2: en qué unidad de systemd empezó cada proceso (unithome) y qué ha ejecutado su cadena (unitchain). Sin lo
        primero el resto del linaje sigue, y lo que arranca systemd cuenta todo como un servicio."""
        from arx.modules import unithome
        self.homes = None
        if self.nested:
            self.why["homes"] = tr("Arx runs inside a container with its own pid namespace")
            return
        try:
            off = unithome.offsets(self._btf())
            if off is None:
                raise b.BpfError(0, tr("this kernel's BTF lacks what telling the unit of each process needs"))
            if off["chain"] is None:
                self.why["chain"] = tr("this kernel's BTF lacks what telling which programs a service runs needs")
            elif not hookmode.decides():
                self.why["chain"] = hookmode.why()
            else:
                try:
                    self.homes = unithome.Homes(off, self.store, chain=True)
                except (OSError, ValueError) as e:           # este núcleo no lo acepta: cuenta la unidad, sin más
                    self.why["chain"] = str(e)[:300]
            self.homes = self.homes or unithome.Homes(off, self.store)
            self.loaded["homes"] = True
        except (OSError, ValueError) as e:
            self.why["homes"] = str(e)[:300]

    def _kept(self) -> list:
        return [x for x in (getattr(self, "scripts", None), getattr(self, "homes", None)) if x is not None]

    def map_fds(self) -> list[int]:
        """Los mapas clavados: los del linaje, los de los guiones y los de las unidades."""
        return [getattr(self, a) for a, *_r in self.MAPS.values()] + [fd for k in self._kept() for fd in k.map_fds.values()]

    def own_fds(self) -> list[int]:
        return self.fds + [fd for k in self._kept() for fd in k.fds]

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH, flags: int = 0) -> int:
        a = bytearray(b._attr([(0, "I", kind), (4, "I", k), (8, "I", v), (12, "I", n), (16, "I", flags)]))
        a[28:28 + 16] = name[:15].ljust(16, b"\0")
        fd = b._sys(b.BPF_MAP_CREATE, bytes(a))
        self.fds.append(fd)
        return fd

    def _specs(self) -> dict:
        n = min(CREDEXP_MAX_CAP, 2 * threads_max())
        return {name: (a, k, v, n if cnt is None else cnt, fl, kind, label)
                for name, (a, k, v, cnt, fl, kind, label) in self.MAPS.items()}

    def _reuse(self, specs: dict) -> dict | None:
        """Los mapas clavados por el gate anterior, si están todos y son de esta forma (si no, None y se crean nuevos)."""
        self.prev_links = {n for n in (*LINEAGE_LINKS, *TRACKER_LINKS) if self.store.exists(n)}
        got: dict[str, int] = {}
        ok = True
        for name, (_attr, k, v, n, flags, kind, _label) in specs.items():
            fd = self.store.get(name)
            if fd is None:
                if name in self.ADDED and not self.store.exists(name):
                    continue
                ok = False
                break
            got[name] = fd
            if not _map_spec_ok(fd, kind, k, v, n, flags):
                ok = False
                break
        if ok:
            try:
                raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, got["lineage_state"], struct.pack("<I", 3), b"\0" * 8)
                ok = bool(raw) and struct.unpack("<Q", raw)[0] == LAYOUT
            except (b.BpfError, OSError):
                ok = False
        if not ok:
            for fd in got.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            return None
        return got

    def _pin_all(self, specs: dict, links: dict) -> bool:
        ok = True
        for name, spec in specs.items():
            if not self.reused or name in self.fresh:
                ok = self.store.pin(getattr(self, spec[0]), name) and ok
        for name, lfd in links.items():
            ok = self.store.pin(lfd, name) and ok
        if not ok:
            self.why["pins"] = tr("could not pin the lineage in bpffs ({p}): a restart of the gate starts it afresh",
                                  p=self.store.base)
        return ok

    def armed_ns(self) -> int:
        """El instante en que se armó credforge (shield_state[0]); 0 sin armar."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.state_fd, struct.pack("<I", 0), b"\0" * 8)
            return struct.unpack("<Q", raw)[0] if raw else 0
        except (b.BpfError, OSError, AttributeError):
            return 0

    def arm(self) -> int:
        """credforge en marcha desde YA (después de enganchar todos sus rastreadores): lo que nazca después pasa por el
        fork; lo de antes se siembra la primera vez que se vea. Devuelve el instante (CLOCK_BOOTTIME, ns)."""
        self.load_ns = boottime_ns()
        b.map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<Q", self.load_ns))
        self.continuous = True
        return self.load_ns

    def pause(self) -> bool:
        """credforge deja de juzgar y el fork de apuntar, sin borrar nada. True si estaba armado."""
        armed = bool(self.armed_ns())
        if armed:
            b.map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<Q", 0))
        return armed

    def reconcile(self, proc: str = "/proc") -> list[dict]:
        """En pausa, con los rastreadores contestando otra vez: la identidad legítima de cada hilo pasa a ser la que tiene,
        lo de los hilos que ya no están se borra y los contenedores nuevos reciben su marca. Después, arm(). Devuelve
        [{pid, exe, uids}] de los procesos con un hilo que no era root y ahora lo es, sin que su ejecutable sea un set-uid
        de root."""
        kept, raised, wrote = set(), {}, []
        for pid in _numbers(proc):
            for tid in _numbers(f"{proc}/{pid}/task"):
                key, uids = struct.pack("<I", tid), _thread_uids(proc, pid, tid)
                if uids is None:
                    continue
                kept.add(key)
                was, now = self._identity(key), _identity_value(uids)
                if was == now:
                    continue
                if was is not None and 0 in uids and not was[0] & 1 and pid not in raised and \
                        not _setuid_root_file(f"{proc}/{pid}/exe"):
                    raised[pid] = {"pid": pid, "exe": _exe_of(proc, pid), "uids": list(uids)}
                b.map_update(self.credexp_fd, key, now)
                wrote.append((key, pid, tid))
        if wrote:
            time.sleep(SETTLE_S)      # un setuid que se aplicaba mientras se leía: el rastreador y /proc ya dicen lo mismo
        for key, pid, tid in wrote:
            uids = _thread_uids(proc, pid, tid)
            if uids is not None and self._identity(key) != _identity_value(uids):
                b.map_update(self.credexp_fd, key, _identity_value(uids))
        for key in b.map_items(self.credexp_fd, 4, 8, limit=CREDEXP_MAX_CAP):
            if key not in kept:
                b.map_delete(self.credexp_fd, key)
        seed_containers(self, proc)
        return list(raised.values())[:UNEXPLAINED_MAX]

    def _identity(self, key: bytes) -> bytes | None:
        try:
            return b._elem(b.BPF_MAP_LOOKUP_ELEM, self.credexp_fd, key, b"\0" * 8)
        except (b.BpfError, OSError):
            return None

    def disarm(self) -> None:
        """Sin rastreadores (la cobertura del núcleo se cierra o se recarga): credforge se apaga y las identidades se
        borran. Lo que cambie de cuenta mientras tanto no queda con una identidad vieja; al volver a armar, TOFU."""
        self.load_ns = 0
        self.continuous = False
        try:
            b.map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<Q", 0))
            for k in list(b.map_items(self.credexp_fd, 4, 8, limit=CREDEXP_MAX_CAP))[:CREDEXP_MAX_CAP]:
                b.map_delete(self.credexp_fd, k)
        except (b.BpfError, OSError):
            pass

    def fds_dict(self) -> dict:
        return {"credexp": self.credexp_fd, "holds": self.holds_fd, "ctrs": self.ctrs_fd,
                "escapes": self.escapes_fd, "esc_seq": self.esc_seq_fd, "shield_state": self.state_fd,
                "lineage_state": self.lstate_fd, "lineage_cnt": self.lcnt_fd, "pending": self.pending_fd,
                "kids": self.kids_fd, **(self.homes.lsm_fds() if getattr(self, "homes", None) is not None else {})}

    def born_of_init(self, pid: int, birth_ns: int) -> bool | None:
        """¿Lanzó el PID 1 a ese proceso (el que nació en ese instante, en ns desde el arranque)? None: no se sabe (nació
        antes que este seguimiento, o el PID 1 lanzó miles después)."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.kids_fd, struct.pack("<I", pid), b"\0" * 8)
        except (b.BpfError, OSError):
            return None
        return True if birth_ns and raw and struct.unpack("<Q", raw[:8])[0] == birth_ns else None

    def counters(self) -> dict[str, int]:
        """Revisión de L1 (#22): {«holds_full»: marcas de retención que no cupieron, «ctrs_full»: de contenedor,
        «scripts_full»: procesos de los que no cupo su guion, «homes_full»: ni su unidad}."""
        out = {}
        for name, store in (("scripts_full", getattr(self, "scripts", None)), ("homes_full", getattr(self, "homes", None))):
            if store is not None:
                try:
                    out[name] = store.lost()
                except (b.BpfError, OSError):
                    out[name] = 0
        for i, name in enumerate(LCNT):
            try:
                raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.lcnt_fd, struct.pack("<I", i), b"\0" * 8)
                out[name] = struct.unpack("<Q", raw)[0] if raw else 0
            except (b.BpfError, OSError, AttributeError):
                out[name] = 0
        return out

    # retención (L1-8)
    def hold_mark(self, procs) -> int:
        """Marca esos procesos [(pid, nacimiento en ns desde el arranque)] con un id nuevo: todo lo que lancen desde ya
        la hereda en el núcleo, antes de correr. Devuelve el id (0: no se puede, en un espacio de pids anidado)."""
        if getattr(self, "nested", False):
            return 0
        hid = self.next_hold
        self.next_hold = hid + 1 if hid < 0x7FFFFFFF else 1
        for pid, birth in list(procs)[:4096]:
            if isinstance(pid, int) and isinstance(birth, int) and pid > 1:
                if not birth:   # revisión de L1 (#11): con su nacimiento de /proc, un pid reutilizado no hereda nada
                    ticks = proc_ticks(pid)
                    birth = TICKS | ticks if ticks is not None else 0
                b.map_update(self.holds_fd, struct.pack("<I", pid), struct.pack("<QQ", hid, birth))
        return hid

    def hold_family(self, hid: int) -> list[tuple[int, int]]:
        """[(pid, nacimiento ns)] de lo marcado con ese id (los marcados a mano y lo que lanzaron)."""
        out = []
        for k, v in b.map_items(self.holds_fd, 4, 16, limit=MARKS_MAX).items():
            got, birth = struct.unpack("<QQ", v)
            if got == hid:
                # una marca puesta desde /proc lleva sus ticks: se devuelve en ns como las del núcleo
                out.append((struct.unpack("<I", k)[0], (birth & ~TICKS) * _ns_per_tick() if birth & TICKS else birth))
        return out

    def hold_clear(self, hid: int) -> None:
        for pid, _birth in self.hold_family(hid):
            b.map_delete(self.holds_fd, struct.pack("<I", pid))

    # contenedores (L1-9)
    def contained(self) -> list[dict]:
        """[{pid, cgroup (id del cgroup donde ejecutó dentro), birth_ns}] de lo marcado (las sembradas desde /proc, con
        su nacimiento pasado a ns)."""
        out = []
        for k, v in b.map_items(self.ctrs_fd, 4, 16, limit=MARKS_MAX).items():
            cg, birth = struct.unpack("<QQ", v)
            birth = (birth & ~TICKS) * _ns_per_tick() if birth & TICKS else birth
            out.append({"pid": struct.unpack("<I", k)[0], "cgroup": cg, "birth_ns": birth})
        return out

    def escapes(self) -> list[dict]:
        """Lo que ejecutó con la raíz del host teniendo la marca de contenedor, desde la última vez (y fuera del mapa)."""
        try:
            count = self.__dict__.get("_esc")
            if count is None or count.fd != self.esc_seq_fd:
                count = self._esc = b.Counter(self.esc_seq_fd)
            seq = count.read()
        except (b.BpfError, OSError):
            seq = self.last_esc + 1
        if seq == self.last_esc:
            return []
        self.last_esc = seq
        out = []
        for k, v in b.map_items(self.escapes_fd, 4, ESC_VALUE, limit=1024).items():
            b.map_delete(self.escapes_fd, k)
            kt, cg, ino, level = struct.unpack("<QQQQ", v)
            out.append({"pid": struct.unpack("<I", k)[0], "ktime": kt, "cgroup": cg, "root_ino": ino,
                        "pid_level": level, "full": level == 0})
        return out

    def prune(self, alive=None) -> int:
        """Las marcas de procesos que ya no existen (o cuyo número es de otro), fuera. Devuelve cuántas."""
        n = 0
        for fd in (self.holds_fd, self.ctrs_fd):
            for k, v in b.map_items(fd, 4, 16, limit=MARKS_MAX).items():
                pid = struct.unpack("<I", k)[0]
                birth = struct.unpack("<QQ", v)[1]
                if not _alive_with_birth(pid, birth):
                    b.map_delete(fd, k)
                    n += 1
        return n

    def close(self) -> None:
        for store in self._kept():
            store.close()
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


def canary(lin: "Lineage", timeout: float = 5.0) -> bool | None:
    """Revisión de L1 (punto 5a): credforge funciona de verdad. Un hilo propio (root, como el gate: la identidad
    legítima va por hilo) se pone en el núcleo una identidad legítima que no es root (lo que vería tras un DirtyCred) y
    abre /etc/hostname: tiene que darle EPERM; luego se le devuelve la suya. Sin lanzar ningún proceso (el gate no lanza
    nada: gatefix). True si se negó, False si no, None si no se pudo probar. Su registro es del propio Arx: no da
    hallazgo ni se para (should_stop nunca para al propio proceso)."""
    import threading
    if getattr(lin, "nested", False):
        return None   # el tid del núcleo no es el que ve Arx: no se puede escribir su identidad
    res: dict = {}

    def probe() -> None:
        key = struct.pack("<I", threading.get_native_id())
        try:
            old = b._elem(b.BPF_MAP_LOOKUP_ELEM, lin.credexp_fd, key, b"\0" * 8)
            b.map_update(lin.credexp_fd, key, struct.pack("<II", 0, 65534))
        except (b.BpfError, OSError):
            return
        try:
            os.close(os.open("/etc/hostname", os.O_RDONLY))
            res["v"] = False
        except PermissionError:
            res["v"] = True
        except OSError:
            res["v"] = None
        finally:
            try:
                if old:
                    b.map_update(lin.credexp_fd, key, old)
                else:
                    b.map_delete(lin.credexp_fd, key)
            except (b.BpfError, OSError):
                pass
    t = threading.Thread(target=probe, name="arx-canary", daemon=True)
    t.start()
    t.join(timeout)
    return res.get("v")


def _alive_with_birth(pid: int, birth_ns: int) -> bool:
    """¿Sigue vivo ese proceso (y es el mismo)? Una marca puesta a mano (nacimiento 0) vale mientras el pid exista; esas
    las quita también quien la puso (hold_clear) al soltar."""
    from arx.modules import kguard
    start = kguard._birth(pid)
    if start is None:
        return False
    if birth_ns & TICKS:
        return birth_ns & ~TICKS == start
    return birth_ns == 0 or kguard.same_birth(pid, birth_ns, start)


# ── lo que el gate pone en los mapas ─────────────────────────────────────────
def exe_key_of(path: str, mountinfo: str | None = None) -> bytes | None:
    """La misma clave que calcula exe_key() en el núcleo para el fichero de `path` (ruta real): (ino, s_dev del
    superbloque, nsec y sec del ctime)."""
    from arx.modules import kguard
    try:
        real = os.path.realpath(path)
        st = os.stat(real)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    dev = kguard.sb_dev(real, mountinfo)
    if dev is None:
        return None
    ns = st.st_ctime_ns
    return struct.pack("<QIIq", st.st_ino, dev & 0xFFFFFFFF, ns % 1_000_000_000, ns // 1_000_000_000)


def key_is(key: bytes, st: os.stat_result) -> bool:
    """¿Es esa clave la del fichero de `st`, tal como estaba entonces?"""
    ino, _dev, nsec, sec = struct.unpack("<QIIq", key)
    return (ino, sec * 1_000_000_000 + nsec) == (st.st_ino, st.st_ctime_ns)


RUNTIMES = ("runc", "crun", "youki", "runsc", "containerd-shim-runc-v2", "containerd-shim-runsc-v1",
            "containerd-shim-kata-v2",
            # liblxc: para entrar en un contenedor privilegiado (`incus exec`, `lxc exec`, lxc-attach) el propio programa se
            # reejecuta desde una copia sellada de sí mismo, como runc
            "incusd", "lxd", "lxc-attach", "lxc-start", "lxc-execute")
# revisión de L1 (#18): sin sshd ni sshd-session: también escuchan los sockets de `ssh -R` (streamlocal), que no son
# agentes; el del reenvío del agente (/tmp/ssh-XXXX/agent.<pid>) ya lo reconoce kguard por su nombre
AGENTS = ("ssh-agent", "gpg-agent", "gnome-keyring-daemon", "ssh-agent-switcher")
SWAP_TOOLS = ("systemd-udevd", "udevadm", "systemd-logind", "systemd-sleep", "blkid", "lvm", "swapon", "swapoff",
              "mkswap", "swaplabel", "lsblk", "udisksd", "mdadm", "multipathd", "cryptsetup",
              "wipefs", "blockdev", "partprobe", "grub-probe", "grub2-probe", "os-prober", "fsck", "systemd-fsck",
              "e2fsck", "sfdisk", "fdisk", "parted", "dmsetup", "kpartx", "partx", "multipath", "btrfs", "bcachefs", "zpool",
              "zramctl", "systemd-zram-generator", "smartctl", "smartd", "hdparm", "fwupd")
# revisión de L1 (#8): kexec-tools lee /proc/kcore (cabeceras ELF) para preparar kdump en x86_64; kdump-tools corre como
# servicio; makedumpfile también. crash no (verificación de 5e578fe): es una herramienta interactiva que lee la memoria
# del núcleo a voluntad de quien la usa; quien la necesite, la acepta
KCORE_TOOLS = ("kexec", "makedumpfile", "kdump-config")
BPF_TOOLS = ("falco", "tetragon", "cilium-agent", "bpftrace", "bpftool", "ebpf.plugin", "system-probe", "sysdig",
             "osqueryd", "tracee", "kubearmor", "pixie", "parca-agent", "pyroscope", "beyla", "systemd", "systemd-nsresourced",
             "udev-hid-bpf", "bpftune", "xdp-loader", "xdp-filter")
TOOL_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/systemd", "/lib/systemd", "/usr/libexec",
             "/usr/lib/openssh", "/usr/libexec/openssh", "/usr/local/bin", "/usr/local/sbin",
             "/usr/libexec/netdata/plugins.d", "/usr/lib/netdata/plugins.d", "/opt/falco/bin",
             "/usr/lib/gnupg", "/usr/libexec/gpg", "/usr/lib/gnupg2",
             # revisión de L1 (#19): udisks2 y fwupd viven fuera de /usr/bin
             "/usr/libexec/udisks2", "/usr/lib/udisks2", "/usr/libexec/fwupd", "/usr/lib/fwupd",
             # Incus: el paquete de Debian y Fedora, y el de Zabbly; LXD: el de openSUSE y Alpine
             "/usr/libexec/incus", "/usr/lib/incus", "/opt/incus/bin", "/usr/lib/lxd",
             # systemd-gpt-auto-generator lee la tabla de particiones en cada daemon-reload
             "/usr/lib/systemd/system-generators", "/lib/systemd/system-generators")


_names: dict = {}              # directorio → (su firma, lo que tiene)


def _names_in(d: str) -> frozenset:
    """Los nombres que hay en un directorio, leídos otra vez solo si cambió."""
    sig = statsig.settling_at(d)
    if sig is None:
        return frozenset()
    hit = _names.get(d)
    if hit is None or hit[0] != sig:
        try:
            hit = (sig, frozenset(os.listdir(d)))
        except OSError:
            return frozenset()
        _names[d] = hit
    return hit[1]


def find_tools(names) -> list[str]:
    """Las rutas reales de esos programas en los directorios del sistema, solo si root las puso ahí y nadie más puede
    reescribirlas (procid.trusted_file): una copia en /tmp con el mismo nombre no cuenta."""
    from arx.modules import procid
    out: list[str] = []
    dirs = [(d, _names_in(d)) for d in dict.fromkeys(os.path.realpath(d) for d in TOOL_DIRS)]     # /bin es /usr/bin: una vez
    for name in names:
        for d, there in dirs:
            if name not in there:
                continue
            real = os.path.join(d, name)       # `d` ya es la ruta real: solo un enlace la cambia
            try:
                mode = os.lstat(real).st_mode
                if stat.S_ISLNK(mode):
                    real = os.path.realpath(real)
                    mode = os.stat(real).st_mode
            except OSError:
                continue
            if real in out or not stat.S_ISREG(mode):
                continue
            if procid.trusted_file(real) is not None:
                out.append(real)
    return out


_verified_memo = memo.Memo(ttl=86400.0, retry=2.0, retry_max=120.0, size=64)   # por generación de paquetes


class SomeUnread(OSError):
    """Alguna lista de dpkg no se pudo leer: de lo que no salió en las demás (`found`) no se sabe si es de un paquete."""

    def __init__(self, found: dict[str, str]):
        super().__init__("dpkg lists")
        self.found = found


def _dpkg_owners(paths, info: str = "/var/lib/dpkg/info") -> dict[str, str]:
    """{ruta: paquete} de los .list de dpkg (sin lanzar dpkg-query: el gate no lanza procesos)."""
    import glob
    from arx.modules import pkgdb
    want: dict[str, list] = {}
    for p in paths:
        for v, only, but in pkgdb.listed(p):
            want.setdefault(v, []).append((p, only, but))
    asked = {p for rows in want.values() for p, _only, _but in rows}
    found: dict[str, str] = {}
    lists = sorted(glob.glob(os.path.join(info, "*.list")))
    unread = not lists
    for lst in lists:
        try:
            with open(lst, encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    for p, only, but in want.get(line.rstrip("\n"), ()):
                        if p not in found and pkgdb._fits(os.path.basename(lst)[:-5], only, but):
                            found[p] = os.path.basename(lst)[:-5]
        except OSError:
            unread = True
            continue
        if len(found) == len(asked):
            break
    if unread and len(found) < len(asked):
        raise SomeUnread(found)
    return found


def verified_files(paths) -> frozenset:
    """Verificación de 5e578fe: las rutas que son ficheros de un paquete y están como las instaló."""
    return frozenset(p for p, said in file_verdicts(paths).items() if said == "ok")


def file_verdicts(paths) -> dict[str, str]:
    """{ruta: «ok» (está como la instaló su paquete: el md5 de dpkg o los resúmenes de rpm), «altered» (ya no) o «unowned» (de
    ningún paquete)}, sin lanzar procesos; la que falta, es que ahora no se sabe. Recordado por la generación de la base de
    paquetes y la identidad de cada fichero, solo si se supo de todos: si el gestor de paquetes no contesta o un resumen no se
    puede leer, lo probado vale ahora y se vuelve a preguntar al poco (memo), no hasta el cambio de paquetes siguiente."""
    from arx.modules import pkgdb, provenance
    paths = sorted({p for p in paths if isinstance(p, str) and p.startswith("/")})
    if not paths:
        return {}
    try:
        backend, gen = pkgdb.backend(), pkgdb.generation()
    except Exception:  # noqa: BLE001
        return {}

    def check():
        out, sure, whole = {}, True, True
        try:
            owners = _dpkg_owners(paths) if backend == "dpkg" else \
                {p: o for p, o in pkgdb.owners(paths).items() if o} if backend == "rpm" else {}
        except SomeUnread as e:
            owners, sure, whole = e.found, False, False
        except Exception:  # noqa: BLE001 - sin respuesta: nada de serie por ahora, y se vuelve a preguntar
            return memo.Partial({})
        for p, pkg in owners.items():
            try:
                ok = provenance._intact_uncached(p, pkg)
            except Exception:  # noqa: BLE001
                ok = None
            if ok is None:
                sure = False
            else:
                out[p] = "ok" if ok else "altered"
        if whole:
            out.update((p, "unowned") for p in paths if p not in owners)
        return out if sure else memo.Partial(out)
    if gen is None:
        got = check()
        return got.value if isinstance(got, memo.Partial) else got
    return _verified_memo.get((backend, gen, tuple(paths), tuple(_sig(p) for p in paths)), check, {})


def _sig(path: str):
    return statsig.settling_at(path)


def exempt_paths(learned: dict | None = None, comms: dict[str, str] | None = None) -> dict[str, int]:
    """{ruta: bits X_*} de lo que se exceptúa: lo de serie y lo aprendido (exempt_sets)."""
    out, more = exempt_sets(learned, comms)
    for p, bits in more.items():
        out[p] = out.get(p, 0) | bits
    return dict(list(out.items())[:EXEMPT_MAX])


def exempt_sets(learned: dict | None = None,
                comms: dict[str, str] | None = None) -> tuple[dict[str, int], dict[str, int]]:
    """({ruta: bits X_*} de serie, los mismos de lo aprendido). De serie: los runtimes de contenedores, los agentes de claves, las
    herramientas de disco y los agentes de eBPF. De lo aprendido (ruta → bits), lo que pase el mismo filtro.
    Verificación de 5e578fe: de serie, por su nombre, SOLO ficheros de un paquete y como los instaló (python3 copiado
    como /usr/local/bin/bpftrace ya no hereda la excepción); el resto, solo aprendido o aceptado."""
    from arx.modules import procid, rawdisk
    out: dict[str, int] = {}
    named: dict[str, int] = {}
    for bit, names in ((X_RUNTIME, RUNTIMES), (X_AGENT, AGENTS), (X_SWAP, SWAP_TOOLS), (X_BPFREAD, BPF_TOOLS),
                       (X_KCORE, KCORE_TOOLS), (X_PKGMGR, PKG_TOOLS), (X_DISK, rawdisk.TOOLS),
                       (X_DISK, [n for n in SWAP_TOOLS if n not in rawdisk.SHOW])):
        for p in find_tools(names):
            named[p] = named.get(p, 0) | bit
    engine = engine_runtimes(comms=comms)   # revisión de L1 (#3): los runtimes que no viven en los directorios de siempre
    for p in engine:
        named[p] = named.get(p, 0) | X_RUNTIME
    # los que no pasan ese filtro (el directorio del crun de CRI-O es 0775) valen solo si lo prueba su paquete
    for p in runtime_paths(comms=comms):
        named[p] = named.get(p, 0) | X_RUNTIME
    ok = verified_files(named) | engine_owned(engine)
    for p, bits in named.items():
        if p in ok:
            out[p] = bits
    for p, bits in unitpowers.interpreters().items():     # estos no exceptúan nada: dicen a quién se le mira
        out[p] = out.get(p, 0) | bits
    accepts = X_BPFREAD | X_KCORE | X_SWAP | X_DEVMEM | X_SELFMEM | X_RUNTIME | X_DISK
    return out, {p: bits & accepts for p, bits in (learned or {}).items()
                 if isinstance(p, str) and isinstance(bits, int) and p.startswith("/") and procid.trusted_file(p)}


def self_clone(pid: int, proc: str = "/proc", ino: int | None = None, dev: int | None = None) -> bytes | None:
    got = self_clone_of(pid, proc, ino, dev)
    return got[0] if got else None


def self_clone_of(pid: int, proc: str = "/proc", ino: int | None = None,
                  dev: int | None = None) -> tuple[bytes, str] | None:
    """Revisión de L1 (#3): un memfd negado que es, byte a byte, el propio ejecutable de quien lo intentó (un runtime
    que se reejecuta desde una copia sellada, con un nombre o una ruta que Arx no conocía) → su SHA-256 para `hashes`,
    para la próxima vez. Solo si el ejecutable es de root, nadie más puede reescribirlo y está en disco (no es una vía
    sin fichero: lo que se ejecuta ya existe como fichero)."""
    from arx.modules import exeid, procid
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
        fds = [f"{proc}/{pid}/fd/{n}" for n in os.listdir(f"{proc}/{pid}/fd") if n.isdigit()][:256]
    except OSError:
        return None
    if exe.endswith(" (deleted)") or procid.trusted_file(exe) is None \
            or exeid.of(pid, exe, proc) not in (exeid.SAME, exeid.COPY):
        return None
    try:
        st = os.stat(exe)
    except OSError:
        return None
    target = None
    for fd in fds:
        try:
            if not os.readlink(fd).startswith("/memfd:"):
                continue
            fst = fusefence.proc_stat(fd)
        except OSError:
            continue
        if ino is not None:
            # el memfd que apuntó el núcleo (inodo y dispositivo del registro), no el primero del mismo tamaño
            if fst.st_ino != ino or (dev and (os.major(fst.st_dev) << 20 | os.minor(fst.st_dev)) != dev):
                continue
        elif fst.st_size != st.st_size:
            continue
        target = fd
        break
    if target is None:
        return None
    def digest(path):
        h = hashlib.sha256()
        try:
            with fusefence.proc_open(path) as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return None
        return h.digest()
    a, b_ = digest(exe), digest(target)
    return (a, exe) if a is not None and a == b_ else None


RUNTIMES_MAX = 64


def runtime_mark(path: str) -> tuple | None:
    """Un runtime tal como está: (inodo, generación, ctime, SHA-256 en hexadecimal, sus claves del mapa `hashes`), o None si
    no se puede leer o cambió mientras se leía. Las claves: los 32 primeros bytes del SHA-1 (con ceros detrás), SHA-256 y
    SHA-512 (el núcleo usa el algoritmo de IMA de este arranque: ima_hash=)."""
    h1, h256, h512 = hashlib.sha1(), hashlib.sha256(), hashlib.sha512()   # noqa: S324 - es el de IMA, no seguridad
    try:
        with open(path, "rb") as f:
            st, gen = os.fstat(f.fileno()), b.file_generation(f.fileno())
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h1.update(chunk)
                h256.update(chunk)
                h512.update(chunk)
            after = os.fstat(f.fileno())
    except OSError:
        return None
    if statsig.settling(st) != statsig.settling(after):
        return None
    return st.st_ino, gen, st.st_ctime_ns, h256.hexdigest(), frozenset(
        {h1.digest().ljust(32, b"\0"), h256.digest(), h512.digest()[:32]})


def runtime_hashes(paths) -> set[bytes]:
    """Las claves del mapa `hashes` de esos runtimes (runtime_mark)."""
    return {h for m in map(runtime_mark, list(paths)[:RUNTIMES_MAX]) if m is not None for h in m[4]}


ENGINES = ("dockerd", "containerd", "crio", "podman", "conmon")
# revisión de L1 (#3): runc fuera de los directorios de siempre (k3s y rke2 en /var/lib/rancher, el snap de docker,
# microk8s, /opt): junto al binario de cada motor en marcha, en la configuración de containerd/dockerd/cri-o, y en los
# sitios conocidos de esas distribuciones
ENGINE_COMMS = ("dockerd", "containerd", "crio", "podman", "k3s", "k3s-server", "k3s-agent", "rke2", "kubelet",
                "containerd-shim", "containerd-shim-runc-v2", "conmon", "microk8s.daemon-containerd")
RUNTIME_NAMES = ("runc", "crun", "youki", "runsc")
LXD_SNAP = "/snap/lxd/current/bin/lxd"        # es a la vez el motor y lo que se reejecuta (liblxc)
RUNTIME_GLOBS = ("/var/lib/rancher/k3s/data/*/bin/{n}", "/var/lib/rancher/rke2/bin/{n}",
                 "/var/lib/rancher/rke2/data/*/bin/{n}", "/snap/docker/current/bin/{n}",
                 "/snap/microk8s/current/bin/{n}", "/opt/containerd/bin/{n}", "/opt/bin/{n}")
RUNTIME_CONFIGS = ("/etc/containerd/config.toml", "/var/lib/rancher/k3s/agent/etc/containerd/config.toml",
                   "/var/lib/rancher/rke2/agent/etc/containerd/config.toml", "/etc/docker/daemon.json",
                   "/etc/crio/crio.conf", "/etc/crio/crio.conf.d/*")
_CONF_PATH_RE = __import__("re").compile(r'(?:BinaryName|runtime_path|"path")\s*[=:]\s*"(/[^"]{1,200})"')
# verificación de dd5b203 (regresión parcial del #3): el directorio de datos de cada motor que trae su propio runtime, y
# el nombre de su proceso. Un runtime ahí vale de serie si es de root, nadie más puede reescribirlo (ni él ni ningún
# directorio por encima) y su motor está en marcha desde un programa de root que nadie más puede reescribir
ENGINE_DATA = {"/var/lib/rancher/k3s/": ("k3s", "k3s-server", "k3s-agent"), "/var/lib/rancher/rke2/": ("rke2",),
               "/snap/docker/": ("dockerd",), "/snap/lxd/": ("lxd",),
               "/snap/microk8s/": ("microk8s.daemon-containerd", "containerd")}


def rewritten_at(shield, path: str) -> int | None:
    """Cuándo (su ctime, en segundos) si es un runtime que alguien reescribió en su sitio; si no, None."""
    try:
        return int(os.stat(path).st_ctime) if path in tuple(shield.rewritten) else None
    except (OSError, TypeError):
        return None


def _trusted_chain(path: str) -> bool:
    """¿El fichero y cada directorio por encima, hasta /, son de root y nadie más puede escribirlos (salvo un directorio
    con el bit pegajoso)? Si no, quien escribe en uno de ellos puede cambiar el fichero de debajo."""
    from arx.modules import procid
    if procid.trusted_file(path) is None:
        return False
    d = os.path.dirname(path)
    while True:
        try:
            st = os.stat(d)
        except OSError:
            return False
        if st.st_uid not in procid.TRUSTED_UIDS or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX):
            return False
        if d == "/":
            return True
        d = os.path.dirname(d)


def running_engines(proc: str = "/proc") -> set[str]:
    """Los nombres de los motores en marcha cuyo programa es de root y nadie más puede reescribirlo."""
    from arx.modules import exeid, procid
    want = {c for comms in ENGINE_DATA.values() for c in comms}
    out: set[str] = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            with open(f"{proc}/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
                comm = f.read().strip()
            if comm not in want or comm in out:
                continue
            exe = os.readlink(f"{proc}/{pid}/exe")
        except OSError:
            continue
        if procid.trusted_file(exe) is not None and not exeid.another(int(pid), exe, proc):
            out.add(comm)
    return out


def engine_owned(paths, proc: str = "/proc") -> frozenset:
    """De esas rutas, las que viven en el directorio de datos de un motor en marcha (ENGINE_DATA) con toda su cadena de
    directorios de root (k3s y rke2 instalados por script, el snap de docker)."""
    cands = [p for p in paths if any(p.startswith(root) for root in ENGINE_DATA)]
    if not cands:
        return frozenset()
    engines = running_engines(proc)
    return frozenset(p for p in cands
                     if any(p.startswith(root) and engines & set(comms) for root, comms in ENGINE_DATA.items())
                     and _trusted_chain(p))


def _comms(proc: str = "/proc") -> dict[str, str]:
    """{pid: su nombre} de todo lo que corre."""
    out = {}
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            with open(f"{proc}/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
                out[pid] = f.read().strip()
        except OSError:
            continue
    return out


def engine_runtimes(proc: str = "/proc", comms: dict[str, str] | None = None) -> list[str]:
    """Los de `runtime_paths` que son ficheros de root que nadie más puede reescribir (procid.trusted_file)."""
    from arx.modules import procid
    return [p for p in runtime_paths(proc, comms) if procid.trusted_file(p) is not None]


def runtime_paths(proc: str = "/proc", comms: dict[str, str] | None = None) -> list[str]:
    """Los runc/crun/youki/runsc de este host que no están en TOOL_DIRS: los que hay junto al ejecutable de un motor de
    contenedores en marcha, los que nombra la configuración de containerd/dockerd/cri-o y los de los sitios de k3s,
    rke2, el snap de docker y microk8s. Solo dice dónde están, no que sean de fiar (engine_runtimes). El tope es para
    los que no son de root: los que una cuenta ponga junto a un programa suyo con el nombre de un motor no dejan fuera a
    los del sistema."""
    import glob
    from arx.modules import procid
    cand: list[str] = []
    for pid, comm in (_comms(proc) if comms is None else comms).items():
        if comm not in ENGINE_COMMS and not comm.startswith("containerd-shim"):
            continue
        try:
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        cand += [os.path.join(os.path.dirname(exe), n) for n in RUNTIME_NAMES]
    for pattern in RUNTIME_GLOBS:
        for n in RUNTIME_NAMES:
            cand += glob.glob(pattern.format(n=n))[:16]
    cand += glob.glob(LXD_SNAP)
    for pattern in RUNTIME_CONFIGS:
        for conf in glob.glob(pattern)[:16]:
            try:
                with open(conf, encoding="utf-8", errors="replace", newline="\n") as f:
                    cand += [m for m in _CONF_PATH_RE.findall(f.read(1 << 20))]
            except OSError:
                continue
    ours: dict[str, None] = {}
    others: dict[str, None] = {}
    for c in dict.fromkeys(cand):
        try:
            real = os.path.realpath(c)
            if real in ours or real in others or os.path.basename(real) not in RUNTIME_NAMES and c != LXD_SNAP:
                continue
            st = os.stat(real)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            (ours if st.st_uid in procid.TRUSTED_UIDS else others)[real] = None
    return [*ours][:RUNTIMES_MAX] + [*others][:32]


SEALED_NAMES = ("/", *("/" + n for n in RUNTIME_NAMES))   # lo que dice /proc/<pid>/exe de un runtime sellado


def sealed_runtime(root: str, pid: int) -> str | None:
    """La ruta del runtime de contenedores que corre `pid` desde un montaje sellado de sí mismo, donde su enlace no dice
    dónde está: crun ya lo desmontó («/», con el dispositivo y el inodo del disco) y runc 1.2 lo pone en un overlay suyo
    («/runc»: otro dispositivo, y el inodo, el tamaño y las dos fechas del disco; la de cambio no la elige nadie). Si no
    es ninguno de los runtimes de este host, None. Aquí solo se le pone nombre: si es de fiar lo dice después quien
    juzga esa ruta (el paquete de CRI-O deja su directorio 0775)."""
    from arx.modules import fusefence, sweepcache
    try:
        st = fusefence.proc_stat(f"{root}/{pid}/exe")
    except OSError:
        return None
    for path in sweepcache.memo(("runtimes", root), lambda: list(dict.fromkeys(find_tools(RUNTIME_NAMES)
                                                                               + runtime_paths(root)))) or ():
        try:
            here = os.stat(path)
        except OSError:
            continue
        if here.st_ino == st.st_ino and (here.st_dev == st.st_dev or (here.st_size, here.st_mtime_ns, here.st_ctime_ns)
                                         == (st.st_size, st.st_mtime_ns, st.st_ctime_ns)):
            return path
    return None


INNER_RUNTIMES = ("/usr/bin/runc", "/usr/local/bin/runc", "/usr/sbin/runc", "/usr/bin/crun", "/usr/local/bin/crun")
INNER_MAX = 8
INNER_MAX_BYTES = 64 << 20


def inner_runtimes(proc: str = "/proc", comms: dict[str, str] | None = None) -> list[str]:
    """Docker-in-Docker: los runc/crun que hay en la raíz de un motor de contenedores que corre DENTRO de un contenedor
    (su espacio de pids no es el inicial). Su runc se ejecutará desde un memfd sellado; su resumen entra en `hashes`. Es
    un fichero en el disco de ese contenedor (lo ve la vigilancia de drift): no abre una vía «sin fichero»."""
    from arx.modules import safepath
    out: list[str] = []
    for pid, comm in (_comms(proc) if comms is None else comms).items():
        if comm not in ENGINES:
            continue
        try:
            with open(f"{proc}/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
                nspid = next((ln.split()[1:] for ln in f if ln.startswith("NSpid:")), [])
        except OSError:
            continue
        if len(nspid) < 2:
            continue   # un motor del host: sus runtimes son los del host (exempt_paths)
        for path in INNER_RUNTIMES:
            got = safepath.stat_as(f"{proc}/{pid}/root", path)   # sus enlaces, dentro de su raíz: la ruta de verdad
            if got is None:
                continue
            st, full = got[0], f"{proc}/{pid}/root{got[1]}"
            if stat.S_ISREG(st.st_mode) and 0 < st.st_size <= INNER_MAX_BYTES and st.st_uid == 0 and \
                    not st.st_mode & 0o022 and full not in out:
                out.append(full)
            if len(out) >= INNER_MAX:
                return out
    return out


def _root_overlay_upper(pid: int, proc: str = "/proc") -> str | None:
    """La capa escribible (upperdir) del overlay que es la raíz de ese proceso, de su mountinfo; None si su raíz no es
    un overlay (o no se sabe)."""
    try:
        with open(f"{proc}/{pid}/mountinfo", encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
    except OSError:
        return None
    for line in lines:
        left, sep, right = line.partition(" - ")
        parts, rest = left.split(), right.split()
        if not sep or len(parts) < 5 or parts[4] != "/" or len(rest) < 3 or rest[0] != "overlay":
            continue
        for opt in rest[2].split(","):
            if opt.startswith("upperdir="):
                return opt[len("upperdir="):].replace("\\040", " ")
    return None


def _on_root_mount(pid: int, path: str, proc: str = "/proc") -> bool:
    """¿Está esa ruta de la raíz del proceso en el montaje de su raíz, sin otro montado en ella o por encima?"""
    from arx.modules import fusefence
    try:
        with open(f"{proc}/{pid}/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            points = {m["point"] for m in fusefence.parse(f.read(4 << 20))}
    except OSError:
        return False
    return "/" in points and not any(p != "/" and (path == p or path.startswith(p.rstrip("/") + "/")) for p in points)


def inner_runtime_verdicts(proc: str = "/proc", upper_root: str = "", comms: dict[str, str] | None = None) -> list[dict]:
    """Revisión de L1 (punto 5d): Docker dentro de un contenedor (DinD). Su runc interior se VERIFICA
    en espacio de usuario: vale si es el que trae su imagen (la raíz de ese contenedor es un overlay y el fichero no está
    en su capa escribible: nadie lo ha tocado desde que se descargó la imagen, cuyas capas van por su resumen). Verificado, su clave (inodo) entra en `exempt` con X_RUNTIME: solo ESE fichero, dentro de ese
    contenedor, puede ejecutar su copia sellada. Su resumen NO entra en `hashes` (una excepción por contenido valdría en
    todo el host, y el contenido lo elige quien hizo la imagen). Sin verificación, no se exime y se dice.
    [{path, pid, key, verified, why}]"""
    from arx.modules import safepath
    out: list[dict] = []
    for full in inner_runtimes(proc, comms):
        head, _, rel = full[len(proc) + 1:].partition("/root")
        pid = int(head)
        got = safepath.stat_as(f"{proc}/{pid}/root", rel)
        if got is None or got[1] != rel:   # ya no está, o alguien puso un enlace en el camino
            continue
        st = got[0]
        upper = _root_overlay_upper(pid, proc)
        if upper is None:
            verified, why = False, "root is not an overlay"
        elif not _on_root_mount(pid, rel, proc):
            verified, why = False, "on another mount of the container"
        elif os.path.lexists(upper_root + upper + rel):
            verified, why = False, "changed in the container (in its writable layer)"
        else:
            verified, why = True, "as its image shipped it"
        ns = st.st_ctime_ns if getattr(st, "st_ctime_ns", None) is not None else int(st.st_ctime * 1e9)
        key = struct.pack("<QIIQ", st.st_ino, (os.major(st.st_dev) << 20) | os.minor(st.st_dev),
                          ns % 1_000_000_000, ns // 1_000_000_000)
        out.append({"path": full, "pid": pid, "key": key, "verified": verified, "why": why})
    return out


def swap_devices(swaps: str | None = None, dev_root: str = "") -> set[int]:
    """Los dispositivos de bloques en uso como swap (dev_t del núcleo, MKDEV): particiones, LVM, zram. Los ficheros de
    swap los reconoce el núcleo por S_SWAPFILE."""
    from arx.modules import kguard
    if swaps is None:
        swaps = kguard._read("/proc/swaps", 65536)
    out = set()
    for line in textlines(swaps)[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "partition" and parts[0].startswith("/dev/"):
            rd = kguard._rdev(dev_root + parts[0].replace("\\040", " "))
            if rd:
                out.add(kguard.kernel_dev(*rd))
    return out


def strict_devmem() -> bool | None:
    """¿Trae este núcleo CONFIG_STRICT_DEVMEM (/dev/mem no da la RAM)? None si no se sabe (sin config). Lo que se supo
    vale mientras corra este núcleo: su configuración es la de cuando se compiló."""
    import gzip
    rel = os.uname().release
    if rel in _devmem:
        return _devmem[rel]
    for path in (f"/boot/config-{rel}", "/proc/config.gz", f"/lib/modules/{rel}/config"):
        try:
            if path.endswith(".gz"):
                with gzip.open(path, "rt", errors="replace") as f:
                    text = f.read()
            else:
                with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                    text = f.read()
        except OSError:
            continue
        _devmem[rel] = "CONFIG_STRICT_DEVMEM=y" in text
        return _devmem[rel]
    return None


_devmem: dict[str, bool] = {}     # la versión del núcleo → lo que dijo su configuración


# Los mapas de identidad en uso (uno por ShieldMaps, también el que se está construyendo): lo que el gate comprueba llega
# a todos en el acto (know_arx), sin esperar al repaso de 30 s
_live_shields: weakref.WeakSet = weakref.WeakSet()
_live_lock = threading.Lock()


def _live() -> list:
    with _live_lock:
        return list(_live_shields)


def arx_ids() -> set[tuple[int, int]]:
    """La identidad de Arx y este gate, que crea los mapas (selfprotect.Keeper._mine); vacío si no se puede saber
    (entonces nadie pasa por Arx)."""
    try:
        from arx.modules import selfprotect
        return selfprotect.Keeper._mine()
    except Exception as _err:  # noqa: BLE001 - sin identidad, ninguna excepción
        vitals.swallowed("kshield.arx_ids", _err)
        return set()


def know_arx(ids=None) -> None:
    """La identidad de Arx, ya, en cada mapa en uso."""
    ids = arx_ids() if ids is None else ids
    for sh in _live():
        try:
            sh.set_arxid(ids)
        except OSError as _err:
            vitals.swallowed("kshield.know_arx", _err)


def knows_arx(pid: int, ticks: int) -> bool:
    """¿Está ese proceso en todos los mapas en uso? Sin ninguno, sí: nada le niega nada."""
    return all((pid, ticks) in sh.arxid for sh in _live())


class ShieldMaps:
    """Los mapas propios de los programas de kguard que añade este módulo (las excepciones por ejecutable, los resúmenes
    de los runtimes, los inodos anónimos ya aceptados, los dispositivos de swap, la identidad de Arx y los sockets de
    agentes). Los mantiene el gate."""
    powers_fd = units_fd = script_fd = opts_fd = steps_fd = alias_fd = note_fd = changes_fd = None
    changes_seen: int | None = None
    write_all = False                   # set_exempt: también lo que ya se había escrito
    first_seen: dict | None = None      # {ruta real de un runtime: [inodo, generación, SHA-256]}, lo guarda el gate
    rewritten: tuple = ()               # los que alguien reescribió en su sitio
    unlooked: tuple = ()                # los que no se llegaron a leer, de más de RUNTIMES_MAX: conservan su excepción
    _rt_marks: dict | None = None       # {ruta: (su clave, runtime_mark)} de los ya asentados: no se vuelven a leer
    _rt_good: tuple = ((), False)       # (los runtimes que valen, ¿estaban todos asentados al leerlos?)

    def __init__(self):
        self.fds: list[int] = []
        try:
            self.exempt_fd = self._map(24, 8, EXEMPT_MAX, b"arx_ks_exempt")
            self.changes_fd = self._map(4, 8, 1, b"arx_ks_exechg", b.BPF_MAP_TYPE_ARRAY)
            self.hashes_fd = self._map(32, 4, HASHES_MAX, b"arx_ks_hashes")
            self.anon_ok_fd = self._map(8, 8, 256, b"arx_ks_anonok", 9)
            self.swapdevs_fd = self._map(4, 4, 64, b"arx_ks_swap")
            self.arxid_fd = self._map(16, 4, b.IDENT_MAX, b"arx_ks_arxid")
            self.suid_ok_fd = self._map(48, 4, 256, b"arx_ks_suidok")
            self.suid_aux_fd = self._map(4, 24, 256, b"arx_ks_suidaux", 9)
            self.agents_fd = self._map(8, 8, 4096, b"arx_ks_agents", 9)
            self.powers_fd = self._map(unitpowers.KEY, 8, 2 * unitpowers.MAX, b"arx_ks_powers")
            self.units_fd = self._map(8, unitpowers.NAME, unitpowers.UNITS_MAX, b"arx_ks_units", 9)
            self.given_fd = self._map(8, 8, unitpowers.GIVEN_MAX, b"arx_ks_given", 9)
            self.links_fd = self._map(8, unitpowers.LINK_VALUE, unitpowers.LINKS_MAX, b"arx_ks_links", 9)
            self.runs_fd = self._map(8, unitpowers.RUN_VALUE, unitpowers.RUNS_MAX, b"arx_ks_runs", 9)
            self.exes_fd = self._map(8, unitpowers.EXE_VALUE, unitpowers.EXE_MAX, b"arx_ks_exes", 9)
            self.alias_fd = self._map(8, rareasks.ALIAS_LEN, rareasks.ALIASES_MAX, b"arx_ks_alias", 9)
            try:
                self.note_fd = b.inode_storage_create(b"arx_ks_note", b.BPF_MAP_TYPE_TASK_STORAGE)
                self.fds.append(self.note_fd)
            except (b.BpfError, OSError):
                self.note_fd = None                      # antes de 5.11: lo que carga cada servicio no se mira
            self.script_fd = self._map(4, unitpowers.SCRATCH_LEN, 1, b"arx_ks_script", 6)     # por CPU
            self.opts_fd = self._map(4, unitpowers.FAMILIES * 128, 1, b"arx_ks_opts", 2)
            self.steps_fd = self._map(4, 8, STEPS, b"arx_ks_steps", 2)                       # sus vueltas: solo se cuenta su clave
            b.map_update(self.opts_fd, struct.pack("<I", 0), unitpowers.option_table())
        except BaseException:
            self.close()
            raise
        self.exempt: dict[bytes, int] = {}
        self.powers: dict[bytes, int] = {}
        self.hashes: set[bytes] = set()
        self.swapdevs: set[int] = set()
        self.arxid: set[tuple[int, int]] = set()
        self._id_lock = threading.Lock()
        self._released = False
        with _live_lock:
            _live_shields.add(self)
        # ya, antes de cargar el primer programa: las cargas de BPF del propio Arx que vienen detrás son suyas
        self.set_arxid(arx_ids())

    def _map(self, k: int, v: int, n: int, name: bytes, kind: int = b.BPF_MAP_TYPE_HASH) -> int:
        fd = b.map_create(k, v, n, name, kind)
        self.fds.append(fd)
        return fd

    def fds_dict(self) -> dict:
        return {"exempt": self.exempt_fd, "exe_changes": self.changes_fd, "hashes": self.hashes_fd, "anon_ok": self.anon_ok_fd,
                "swapdevs": self.swapdevs_fd, "arxid": self.arxid_fd, "agents": self.agents_fd,
                "suid_ok": self.suid_ok_fd, "suid_aux": self.suid_aux_fd,
                "powers": self.powers_fd, "unit_names": self.units_fd, "aliases": self.alias_fd,
                "given": self.given_fd, "links": self.links_fd, "exe_names": self.exes_fd, "script_runs": self.runs_fd,
                "script_buf": self.script_fd, "script_opts": self.opts_fd,
                "steps": self.steps_fd, **({} if self.note_fd is None else {"tasknote": self.note_fd})}

    def seed_given(self) -> None:
        """Las entradas que systemd ya había preparado antes de que el núcleo las apuntara."""
        for ino in unitpowers.given_before():
            with contextlib.suppress(b.BpfError, OSError):
                b.map_update(self.given_fd, struct.pack("<Q", ino), struct.pack("<Q", ino))

    def changes(self) -> int | None:
        """Cuántas veces quitó el núcleo una excepción porque su fichero iba a cambiar (exe_changed_program)."""
        if self.changes_fd is None:
            return None
        try:
            return struct.unpack("<Q", b._elem(b.BPF_MAP_LOOKUP_ELEM, self.changes_fd, bytes(4), bytes(8))[:8])[0]
        except (b.BpfError, OSError):
            return None

    def set_exempt(self, keys: dict[bytes, int]) -> None:
        want = {k: v for k, v in list(keys.items())[:EXEMPT_MAX] if isinstance(k, bytes) and len(k) == 24}
        for k in [k for k in self.exempt if k not in want]:
            b.map_delete(self.exempt_fd, k)
        for k, v in want.items():
            if self.write_all or self.exempt.get(k) != v:
                b.map_update(self.exempt_fd, k, struct.pack("<Q", v))
        self.exempt, self.write_all = want, False

    def set_powers(self, msg, mountinfo: str | None = None, now: float | None = None) -> None:
        """Los poderes por unidad (unitpowers): lo aprendido y las unidades observadas, con la clave de ahora de cada
        ejecutable. Lo que se quita, antes que lo que se pone."""
        if self.powers_fd is None:
            return
        seen, notes = set(self._units().values()), set()
        exes = [p[1] for p in map(unitpowers.split_item, (msg or {}).get("items") or ()) if p]
        self.powers_msg, self.powers_snaps, self.powers_at = msg, unitpowers.snap_dirs(exes), time.monotonic()
        self.powers_families = rareasks.session_families()          # antes de escribir: lo que cambie después obliga a repetir
        want = unitpowers.entries(msg, lambda p: exe_key_of(p, mountinfo), seen, time.time() if now is None else now, notes)
        self.powers_notes = sorted(notes)
        for k in [k for k in self.powers if k not in want]:
            b.map_delete(self.powers_fd, k)
            self.powers.pop(k, None)
        for k, v in want.items():
            if self.powers.get(k) != v:
                b.map_update(self.powers_fd, k, struct.pack("<Q", v))
                self.powers[k] = v

    POWERS_AGAIN_S = 5.0

    def powers_again(self) -> bool:
        """Vuelve a mirar lo de set_powers si un snap tiene otra revisión montada, o si quedó algo por comprobar."""
        if self.powers_fd is None or getattr(self, "powers_msg", None) is None:
            return False
        left = any(n[2] in ("snap", "package") for n in self.powers_notes)
        if self.powers_families == rareasks.session_families() \
                and self.powers_snaps == {d: unitpowers.snap_dirs([d + "/current/x"])[d] for d in self.powers_snaps} \
                and not (left and time.monotonic() - self.powers_at >= self.POWERS_AGAIN_S):
            return False
        self.set_powers(self.powers_msg)
        return True

    def _units(self) -> dict[int, str]:
        try:
            return {struct.unpack("<Q", k)[0]: os.fsdecode(v.split(b"\0")[0])
                    for k, v in b.map_items(self.units_fd, 8, unitpowers.NAME, limit=unitpowers.UNITS_MAX).items()}
        except (b.BpfError, OSError):
            return {}

    def unit_name(self, cg2) -> str:
        """El nombre que apuntó el programa para ese cgroup: se sabe aunque la unidad ya no exista."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.units_fd, struct.pack("<Q", int(cg2 or 0)), bytes(unitpowers.NAME))
        except (b.BpfError, OSError):
            return ""
        return os.fsdecode(raw.split(b"\0")[0]) if raw else ""

    def alias_of(self, number) -> str:
        """El alias que apuntó el programa con ese número; vacío si ya no está o no es él."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.alias_fd, struct.pack("<Q", int(number or 0)), bytes(rareasks.ALIAS_LEN))
        except (b.BpfError, OSError):
            return ""
        text = raw.split(b"\0")[0].decode("ascii", "replace") if raw else ""
        return text if text and rareasks.digest(text) == number else ""

    def load_of(self, number) -> str:
        """La identidad del programa que apuntó el núcleo con ese número (bpfasks); vacío si ya no está o no es ella."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.alias_fd, struct.pack("<Q", int(number or 0)), bytes(rareasks.ALIAS_LEN))
        except (b.BpfError, OSError):
            return ""
        return bpfasks.text_of(raw) if raw and rareasks.digest_raw(raw[:rareasks.ALIAS_LEN]) == number else ""

    def box_of(self, number) -> str:
        """La imagen del contenedor de ese cgroup, según lo último que mandó el guardián."""
        got = (getattr(self, "powers_msg", None) or {}).get("boxes")
        return str(got.get(str(number)) or "") if isinstance(got, dict) else ""

    def exe_of(self, ino, unit: str = "") -> str | None:
        """La ruta de un programa por su inodo, para un registro cuyo proceso ya no está."""
        found = {p: k for p, k in getattr(self, "paths_keys", {}).items() if ino and struct.unpack_from("<Q", k)[0] == ino}
        if len(set(found.values())) == 1:
            return min(found)                    # dos nombres del mismo fichero (perl): el primero
        return self._noted_exe(ino) or unitpowers.find_exe(ino, unit)

    def _noted_exe(self, ino) -> str | None:
        """La ruta que apuntó el núcleo de ese programa. Si ya no lleva a él, se olvida: la próxima vez se apunta de nuevo."""
        fd = getattr(self, "exes_fd", None)
        if fd is None or not ino:
            return None
        key = struct.pack("<Q", ino)
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, key, bytes(unitpowers.EXE_VALUE))
            path = unitpowers.exe_path(raw, ino)
            if raw and path is None:
                b.map_delete(fd, key)
            return path
        except (b.BpfError, OSError):
            return None

    def set_suid_pairs(self, items) -> None:
        """Los pares «ruta del set-uid|clave hex de la biblioteca» aprendidos o aceptados: el set-uid se comprueba aquí
        (de root, que nadie más puede reescribir) y su clave se calcula ahora; la de la biblioteca viene del aviso."""
        from arx.modules import procid
        want = set()
        for it in list(items or ())[:256]:
            exe, _, libhex = str(it).rpartition("|")
            try:
                lib = bytes.fromhex(libhex)
            except ValueError:
                continue
            if len(lib) != 24 or not exe.startswith("/") or procid.trusted_file(exe) is None:
                continue
            k = exe_key_of(exe)
            if k is not None:
                want.add(k + lib)
        cur = getattr(self, "suid_pairs", set())
        for k in cur - want:
            b.map_delete(self.suid_ok_fd, k)
        for k in want - cur:
            b.map_update(self.suid_ok_fd, k, struct.pack("<I", 1))
        self.suid_pairs = want

    def lib_key(self, pid: int) -> str | None:
        """La clave (hex) de la biblioteca que suidmap vio en ese proceso (para el aviso y su arx accept)."""
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.suid_aux_fd, struct.pack("<I", pid), b"\0" * 24)
        except (b.BpfError, OSError):
            return None
        return raw[:24].hex() if raw and any(raw[:24]) else None

    def set_hashes(self, keys) -> None:
        want = {k for k in list(keys)[:HASHES_MAX] if isinstance(k, bytes) and len(k) == 32}
        for k in self.hashes - want:
            b.map_delete(self.hashes_fd, k)
        for k in want - self.hashes:
            b.map_update(self.hashes_fd, k, struct.pack("<I", 1))
        self.hashes = want

    def set_swapdevs(self, devs) -> None:
        want = {int(d) for d in list(devs)[:64]}
        for d in self.swapdevs - want:
            b.map_delete(self.swapdevs_fd, struct.pack("<I", d))
        for d in want - self.swapdevs:
            b.map_update(self.swapdevs_fd, struct.pack("<I", d), struct.pack("<I", 1))
        self.swapdevs = want

    def set_arxid(self, ids) -> None:
        """Quién es Arx (selfprotect.known_identity). Lo llaman varios hilos del gate; nunca toca un descriptor ya soltado
        (release)."""
        with self._id_lock:
            if not self._released:
                self.arxid = b.sync_ident(self.arxid_fd, ids, self.arxid)

    def has_arx(self, pid: int) -> bool:
        """¿Está ese proceso, el de ahora, en el mapa de identidad?"""
        return any(p == pid for p, _t in self.arxid)

    def release(self) -> None:
        """Sus descriptores se van a cerrar: desde aquí no se escribe en ellos."""
        with self._id_lock:
            self._released = True
        with _live_lock:
            _live_shields.discard(self)

    def refresh(self, learned: dict | None = None, mountinfo: str | None = None, suid_pairs=None,
                powers=None) -> dict[str, int]:
        """_refresh, y otra vez si mientras tanto cambió uno de esos ficheros (como mucho tres)."""
        for _ in range(3):
            at = self.changes()
            if at is not None and at != self.changes_seen:       # lo que quitó el núcleo ya no está: se escribe todo otra vez
                self.changes_seen, self.write_all = at, True
            paths = self._refresh(learned, mountinfo, suid_pairs, powers)
            if self.changes() == at:
                break
        return paths

    def _refresh(self, learned, mountinfo, suid_pairs, powers) -> dict[str, int]:
        """Pone al día las excepciones (claves recalculadas: un fichero retocado deja de valer), los resúmenes de los
        runtimes, los dispositivos de swap y la identidad de Arx. Devuelve las rutas exceptuadas con sus bits."""
        from arx.modules import kguard
        mountinfo = kguard.own_mountinfo() if mountinfo is None else mountinfo      # una vez para todos los ficheros
        comms = _comms()
        paths = exempt_paths(learned, comms)
        keys, paths_keys = {}, {}
        for p, bits in paths.items():
            k = exe_key_of(p, mountinfo)
            if k is not None:
                keys[k] = keys.get(k, 0) | bits
                paths_keys[p] = k
        self.paths_keys = paths_keys      # entera y de una vez: la lee también el hilo de los registros
        # revisión de L1 (punto 5d): el runc de un Docker dentro de un contenedor, por su inodo y solo si es el de su
        # imagen; nunca por su contenido (antes su resumen entraba en `hashes`, que vale en todo el host)
        inner = inner_runtime_verdicts(comms=comms)
        for v in inner:
            if v["verified"]:
                keys[v["key"]] = keys.get(v["key"], 0) | X_RUNTIME
        self.inner = inner
        # verificación de dd5b203: los runtimes aprendidos al reejecutarse desde su copia sellada (self_clone), que el
        # gate guarda en su estado: valen tras reiniciar o actualizar el gate mientras sean el mismo fichero (su clave)
        learned_rt = {}
        for p, khex in dict(getattr(self, "learned_rt", None) or {}).items():
            k = exe_key_of(p, mountinfo)
            if k is not None and k.hex() == khex and _trusted_chain(p):
                keys[k] = keys.get(k, 0) | X_RUNTIME
                learned_rt[p] = khex
        self.learned_rt = learned_rt
        runtimes = [p for p, bits in paths.items() if bits & X_RUNTIME] + list(learned_rt)
        sig = tuple((p, exe_key_of(p, mountinfo)) for p in runtimes)
        hashes = None
        if sig != getattr(self, "_rt_sig", None) or not self._rt_good[1]:
            hashes = self.as_first_seen(sig)
        for p in runtimes:
            if p not in self._rt_good[0] and p not in self.unlooked and p in paths_keys:  # sigue vigilado, sin su excepción
                keys[paths_keys[p]] = keys.get(paths_keys[p], 0) & ~X_RUNTIME
                paths[p] &= ~X_RUNTIME
        self.set_exempt({k: v for k, v in keys.items() if v})
        if hashes is not None and (sig != getattr(self, "_rt_sig", None) or not hashes <= self.hashes):
            self.set_hashes(hashes)
        self._rt_sig = sig
        self.set_swapdevs(swap_devices())
        self.set_arxid(arx_ids())
        if suid_pairs is not None:
            self.set_suid_pairs(suid_pairs)
        self.set_powers(powers, mountinfo)
        self._runtime_paths = runtimes
        return paths

    def as_first_seen(self, sig) -> set[bytes]:
        """Las claves de `hashes` de los runtimes que valen (y cuáles son: _rt_good). Uno conocido solo por su sitio (el de
        un motor en marcha) se ata a su inodo, su generación y su contenido la primera vez: una actualización trae un
        fichero nuevo y vale; el mismo fichero con otro contenido lo reescribió alguien en su sitio y deja de valer, salvo
        que sea el de su paquete o el que ya se aprendió con esa misma clave (learn_runtime). Lo que cambia mientras se
        lee no vale: su clave ya es otra, y stale() lo ve."""
        marks, good, rewritten, hashes, settled = dict(self.first_seen or {}), [], [], set(), True
        read, self._rt_marks = self._rt_marks or {}, {}
        for p, key in sig[:RUNTIMES_MAX]:
            m = None if key is None else read[p][1] if p in read and read[p][0] == key else runtime_mark(p)
            if m is None:
                continue
            ino, _dev, nsec, sec = struct.unpack("<QIIq", key)
            if (ino, sec * 1_000_000_000 + nsec) != (m[0], m[2]):
                continue
            quiet = time.time_ns() - m[2] > statsig.RACY_NS
            if quiet:
                self._rt_marks[p] = key, m
            real = os.path.realpath(p)
            was = marks.get(real)
            if was and list(was[:2]) == [m[0], m[1]] and was[2] != m[3] and \
                    (self.learned_rt or {}).get(p) != key.hex() and p not in verified_files([p]):
                rewritten.append(real)
                settled = False                     # puede que su paquete conteste luego
                continue
            marks.pop(real, None)
            marks[real] = [m[0], m[1], m[3]]
            good.append(p)
            hashes |= m[4]
            settled = settled and quiet
        self.unlooked = tuple(p for p, _key in sig[RUNTIMES_MAX:])
        self.first_seen, self.rewritten = dict(list(marks.items())[-RUNTIMES_MAX:]), tuple(rewritten)
        self._rt_good = tuple(good), settled
        return hashes

    def stale(self, mountinfo: str | None = None) -> bool:
        """¿Ha cambiado algún runtime conocido (actualizado: inodo o ctime nuevos), o quitó el núcleo una excepción? Barato:
        un stat por runtime. Lo usa el gate cada segundo para no dejar contenedores sin arrancar 30 s tras actualizar runc
        (revisión de L1, #3)."""
        n = self.changes()
        if n is not None and n != self.changes_seen:
            return True
        paths = getattr(self, "_runtime_paths", None)
        if not paths:
            return False
        from arx.modules import kguard, statsig
        seen = []
        for p in paths:
            try:
                seen.append((p, statsig.sig(os.stat(p))))
            except OSError:
                seen.append((p, None))
        want = getattr(self, "_rt_sig", None)
        if getattr(self, "_rt_same", None) == (seen, want):
            return False                     # nada cambió desde que se vio que eran los mismos
        mountinfo = kguard.own_mountinfo() if mountinfo is None else mountinfo
        got = tuple((p, exe_key_of(p, mountinfo)) for p in paths) != want
        self._rt_same = None if got else (seen, want)
        return got

    def learn_runtime(self, path: str) -> bool:
        """Un runtime que se reejecutó desde su copia sellada (self_clone): por su ruta y su clave, para que el gate lo
        guarde y lo vuelva a poner tras reiniciar. Solo un fichero de root con toda su cadena de directorios de root."""
        k = exe_key_of(path)
        if k is None or not _trusted_chain(path):
            return False
        rt = dict(getattr(self, "learned_rt", None) or {})
        if rt.get(path) == k.hex():
            return False
        rt[path] = k.hex()
        self.learned_rt = dict(list(rt.items())[-32:])
        return True

    def add_hash(self, digest32: bytes) -> bool:
        """Un resumen más en `hashes` (la copia sellada de sí mismo que un runtime ejecutó desde memoria y el núcleo
        negó: ver self_clone)."""
        if not isinstance(digest32, bytes) or len(digest32) != 32 or digest32 in self.hashes:
            return False
        self.set_hashes(self.hashes | {digest32})
        return True

    def close(self) -> None:
        if hasattr(self, "_id_lock"):
            self.release()
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


# ── lo que ve el guardián ─────────────────────────────────────────────────────
MEMORY_REASONS = ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM", "LOCKDOWN_BPF_READ_KERNEL", "LOCKDOWN_BPF_WRITE_USER",
                  *LOCKDOWN_PROBES)


# Revisión de las decisiones de 0.1.2: dónde instalan sus paquetes cada demonio que el gate nunca para (Debian, Ubuntu,
# la familia RHEL, Fedora, Amazon Linux y Arch). Con /usr fusionado, /sbin/x y /lib/x se ven por /proc/<pid>/exe como
# /usr/sbin/x y /usr/lib/x. Un demonio con ese nombre en cualquier otra ruta no es el que se protege.
DAEMON_PATHS = {
    "sshd": ("/usr/sbin/sshd", "/usr/bin/sshd"),
    "sshd-session": ("/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session", "/usr/lib/ssh/sshd-session"),
    "sshd-auth": ("/usr/lib/openssh/sshd-auth", "/usr/libexec/openssh/sshd-auth", "/usr/lib/ssh/sshd-auth"),
    "systemd-journald": ("/usr/lib/systemd/systemd-journald",),
    "dbus-daemon": ("/usr/bin/dbus-daemon",),
    "dbus-broker": ("/usr/bin/dbus-broker", "/usr/bin/dbus-broker-launch"),
    "auditd": ("/usr/sbin/auditd",),
    "falco": ("/usr/bin/falco",),
    "osqueryd": ("/usr/bin/osqueryd", "/opt/osquery/bin/osqueryd"),
}


def _canonical(path: str) -> str:
    """La ruta tal como la da el núcleo en un sistema sin /usr fusionado: /sbin/x, /bin/x y /lib/x cuentan como /usr/…"""
    for old, new in (("/sbin/", "/usr/sbin/"), ("/bin/", "/usr/bin/"), ("/lib/", "/usr/lib/")):
        if path.startswith(old):
            return new + path[len(old):]
    return path


def protected_daemon(pid) -> bool:
    """¿Es un demonio que Arx nunca para (sshd, systemd, journald, auditd…) por su identidad de verdad? procid juzga el
    proceso (binario de root en su sitio, el mismo inodo, sus mapas) sin la prueba del paquete, que no cabe en el camino
    rápido del gate; por eso además su ejecutable ha de estar en la ruta de su paquete (DAEMON_PATHS)."""
    if isinstance(pid, bool) or not isinstance(pid, int):
        return False
    if pid <= 1:
        return pid == 1
    try:
        from arx.modules import procid
        name = procid.protected(None, pid, verify_package=False)
        if name is None:
            return False
        exe = _canonical((procid.running_exe(pid) or "").removesuffix(" (deleted)"))
        return exe in DAEMON_PATHS.get(name, ())
    except Exception:  # noqa: BLE001 - sin poder saberlo, no se para (el núcleo ya negó)
        return True


def _own(pid) -> bool:
    """¿Lo hizo Arx (un servicio suyo comprobado o lo que lanzó)?"""
    try:
        from arx.modules import selfprotect
        return selfprotect.is_arx(pid)
    except Exception:  # noqa: BLE001
        return False


def _packaged(exe, pid=None) -> bool | None:
    from arx.modules import kguard
    return kguard._packaged(exe, pid)


def _sev(e: dict, cls: str, *, unequivocal: bool) -> str:
    """Por quién: administración, informativo (si no es inequívoco) o alto; desconocido, medio; quien no administra,
    crítico; un servicio, crítico si se negó o su programa no es de un paquete, alto si no."""
    if cls == "admin":
        return "high" if unequivocal else "info"
    if cls == "unknown":
        return "high" if unequivocal else "med"
    if cls == "nonadmin" or e.get("denied") or unequivocal:
        return "crit"
    return "crit" if _packaged(e.get("exe"), e.get("pid")) is False else "high"


EXEMPT_SET = "kernel_exempt"


def _exempt_item(e: dict, cls: str, bit: int | None) -> dict:
    """Revisión de L1 (#4): lo que hace un servicio con un programa de ruta absoluta es aprendible: `arx accept` (o la
    maduración, ver guard) lo mete en el conjunto `kernel_exempt` («ruta|bits») y kcover se lo manda al gate, que
    vuelve a comprobar el fichero y lo exceptúa en el núcleo por su clave."""
    exe = e.get("exe")
    if cls != "service" or not bit or not isinstance(exe, str) or not exe.startswith("/"):
        return {}
    return {"set": EXEMPT_SET, "item": f"{exe}|{bit}"}


def learned_exemptions(items) -> dict[str, int]:
    """{ruta: bits} de los elementos «ruta|bits» del conjunto `kernel_exempt`."""
    out: dict[str, int] = {}
    for it in list(items or ())[:256]:
        path, _, bits = str(it).rpartition("|")
        if path.startswith("/") and bits.isdigit():
            out[path] = out.get(path, 0) | int(bits)
    return out


def findings_for(e: dict, target: dict, who: str, user, verdict: str, cls: str) -> list[dict]:
    """De un registro de kshield (vía kguard.findings) a su hallazgo."""
    hook, pid = e.get("hook"), e.get("pid")
    if _own(pid):
        return []
    a, bb, name = e.get("a"), e.get("b"), e.get("comm2") or "?"
    target = {**target, "how": hook}
    if hook in unitpowers.POWERS:
        return unitpowers.findings_for(e, target, who, user, verdict, cls)
    if hook == "memexec" and e.get("self_clone"):
        if e.get("self_clone_rewritten"):
            return [{"kind": "fileless_exec", "sev": "high",
                     "detail": tr("{who} is a container runtime that was rewritten in place since Arx first saw it, and "
                                  "it ran a sealed copy of itself from memory: the first try was refused, from now on "
                                  "it is let through", who=who),
                     "why": tr("an update brings a new file; writing over the runtime itself is what a container that "
                               "got out does to run its own code as root. If you did not do it, stop the containers, "
                               "install the runtime again and look at what ran from {when}",
                               when=time.strftime("%Y-%m-%d %H:%M", time.localtime(e["self_clone_rewritten"]))),
                     "target": {**target, "self_clone": e.get("self_clone")},
                     "fp_key": f"fileless_exec|rewritten|{e.get('exe')}|{e.get('self_clone')}"}]
        return [{"kind": "fileless_exec", "sev": "low",
                 "detail": tr("{who} ran a sealed copy of itself from memory, a container runtime Arx did not know: "
                              "the first try was refused, from now on it is let through", who=who),
                 "why": tr("container runtimes run a sealed copy of themselves (CVE-2019-5736); this one lives outside "
                           "the usual places, and its content is the program it already is, on disk"),
                 "target": {**target, "self_clone": e.get("self_clone")},
                 "fp_key": f"fileless_exec|self_clone|{e.get('exe')}"}]
    if hook in ("memexec", "memmap", "selfmem", "anonscript"):
        sev = "crit" if cls in ("nonadmin", "service") else "med" if cls == "unknown" else "info"
        if hook == "anonscript" and not e.get("denied"):
            own = unitpowers.own_input(e)
            if own:
                return []                            # StandardInputText=: el guion lo trae escrito la unidad
            sev = "low" if own is None else sev
        detail = {"memexec": tr("{who} tried to run a program that only exists in memory ({name}, no file on disk): "
                                "{verdict}", who=who, name=name, verdict=verdict),
                  "memmap": tr("{who} tried to load a program that only exists in memory ({name}) through the loader, "
                               "without execve (ld.so /proc/self/fd/N): {verdict}", who=who, name=name,
                               verdict=verdict),
                  "anonscript": tr("{who} read its program from a file without a name ({name}, in memory or already "
                                   "deleted): {verdict}", who=who, name=name, verdict=verdict),
                  "selfmem": tr("{who} opened its own memory for writing (/proc/self/mem): rewriting its own code to "
                                "run something without a file (DDexec): {verdict}", who=who, verdict=verdict)}[hook]
        return [{"kind": "fileless_exec", "sev": sev, "detail": detail,
                 "why": tr("running code without a file on disk is how intruders dodge every check that reads files; "
                           "on a server nothing legitimate does it (container runtimes run a sealed copy of "
                           "themselves, which is let through)"),
                 "harm": [tr("it tried to run a program from memory")],
                 "target": {**target, "pids": [pid] if isinstance(pid, int) else [], "memory_name": name,
                            "inode": a},
                 "fp_key": f"fileless_exec|kernel|{hook}|{e.get('exe')}|{user}"}]
    if hook == "suidmap":
        owner = (int(bb or 0) >> 32) & 0xFFFFFFFF
        pair = {"set": "suid_pairs", "item": f"{e.get('exe')}|{e['lib_key']}"} \
            if e.get("lib_key") and isinstance(e.get("exe"), str) else {}
        return [{"kind": "uid_elevation", "sev": "high" if cls == "admin" else "crit", **pair,
                 "detail": tr("{who}, a set-uid root program running for uid {uid}, tried to load code from a file "
                              "that someone other than root can write ({name}, owner uid {owner}): {verdict}",
                              who=who, uid=int(bb or 0) & 0xFFFFFFFF, name=name, owner=owner, verdict=verdict),
                 "why": tr("a set-uid program only loads root's libraries; loading one a user controls is how "
                           "PwnKit, Looney Tunables and sudo --chroot (CVE-2025-32463) become root, and the kernel "
                           "stopped it before that code ran"),
                 "harm": [tr("it tried to become root by injecting code into a set-uid program")],
                 "target": {**target, "old_uid": int(bb or 0) & 0xFFFFFFFF, "library": name, "library_owner": owner},
                 "fp_key": f"uid_elevation|suidmap|{e.get('exe')}|{name}|{user}"}]
    if hook == "credforge":
        return [{"kind": "uid_elevation", "sev": "crit",
                 "detail": tr("{who} holds a root credential it never obtained (it was uid {legit}: no setuid, no "
                              "set-uid program, no root parent gave it root): {verdict}", who=who, legit=bb,
                              verdict=verdict),
                 "why": tr("a credential that changes in memory without any of the kernel's paths is a kernel "
                           "exploit (DirtyCred, a commit_creds(prepare_kernel_cred(0)) or a direct write into the "
                           "credential)"),
                 "harm": [tr("it became root through a kernel exploit")],
                 "target": {**target, "old_uid": bb, "forged": True},
                 "fp_key": f"uid_elevation|credforge|{e.get('exe')}|{user}"}]
    if hook == "memdev":
        from arx.modules import modguard
        reason = e.get("reason") or str(a)
        if reason == "LOCKDOWN_HIBERNATION":
            return [{"kind": "memory_access", "sev": "info" if cls in ("service", "admin") else "med",
                     "detail": tr("{who} asked the kernel to hibernate, or whether it can: with self-protection on, not "
                                  "without a window", who=who),
                     "why": tr("hibernating leaves the server's whole memory on the disk, with the secrets of everything "
                               "that runs. To do it:  sudo arx protect modules unlock --minutes 10  and then systemctl "
                               "hibernate. If this computer is to do it by itself:  sudo arx protect hibernate allow"),
                     "target": {**target, "reason": reason},
                     "fp_key": f"memory_access|{reason}|{e.get('exe')}|{user}"}]
        memory = reason in MEMORY_REASONS
        locked = bool(e.get("locked")) and cls in ("admin", "unknown")
        sev = "med" if locked or not memory and cls != "admin" else _sev(e, cls, unequivocal=False) if memory else "info"
        what = {"LOCKDOWN_KCORE": tr("the kernel's memory through /proc/kcore"),
                "LOCKDOWN_DEV_MEM": tr("physical memory through /dev/mem or /dev/port"),
                "LOCKDOWN_BPF_READ_KERNEL": tr("kernel memory from a BPF program (bpf_probe_read_kernel)"),
                "LOCKDOWN_KPROBES": tr("a probe on the kernel's code (kprobe), which can read its memory"),
                "LOCKDOWN_TRACEFS": tr("the kernel's tracing files (tracefs), where probes that read memory are set"),
                "LOCKDOWN_BPF_WRITE_USER": tr("the memory of other processes from a BPF program "
                                              "(bpf_probe_write_user)")}.get(reason) or \
            tr("an operation that kernel lockdown would refuse ({reason})", reason=reason)
        would = []
        if e.get("would") or cls == "unit" and e.get("denied"):
            from arx.modules import knownunits
            would = [knownunits.finding(e, "memory_access", who, tr("access to {what}", what=what), {**target, "reason": reason})]
            if not e.get("would"):
                return would
        if cls == "service" and reason in LOCKDOWN_PROBES:
            # lo pide el servicio de una unidad conocida (un agente que mide el servidor): queda apuntado
            return [{"kind": "memory_access", "sev": "info",
                     "detail": tr("the service {who} asked for {what}: {verdict}", who=who, what=what, verdict=verdict),
                     "target": {**target, "reason": reason},
                     "fp_key": f"memory_access|{reason}|{e.get('exe')}|service"}]
        bit = {"LOCKDOWN_KCORE": X_KCORE, "LOCKDOWN_DEV_MEM": X_DEVMEM, "LOCKDOWN_BPF_READ_KERNEL": X_BPFREAD}.get(reason)
        return [*would, {"kind": "memory_access", "sev": sev,
                 **_exempt_item(e, cls, bit),
                 "detail": tr("{who} asked for {what}: {verdict}", who=who, what=what, verdict=verdict),
                 "why": modguard.kmem_why() if locked else
                 tr("with root, these are the ways around every file permission: they read the keys, passwords "
                    "and sessions of every process, or let code into the kernel"),
                 "target": {**target, "reason": reason},
                 "fp_key": f"memory_access|{reason}|{e.get('exe')}|{user}" + ("|locked" if locked else "")}]
    if hook == "swapread":
        sev = _sev(e, cls, unequivocal=False)
        dev = int(a or 0)
        where = tr("the swap file (inode {ino})", ino=bb) if not dev else \
            tr("the swap device {major}:{minor}", major=dev >> 20, minor=dev & 0xFFFFF)
        return [{"kind": "memory_access", "sev": sev, **_exempt_item(e, cls, X_SWAP),
                 "detail": tr("{who} opened {where} for reading: {verdict}", who=who, where=where, verdict=verdict),
                 "why": tr("the swap holds pages of every process's memory (keys, passwords, sessions)"),
                 "target": {**target, "reason": "swap"},
                 "fp_key": f"memory_access|swap|{e.get('exe')}|{user}"}]
    return []
