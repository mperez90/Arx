"""Arx · kbrake — el freno en el núcleo para lo que Arx ya paró por ransomware (rc8, 3c)

El gate para con SIGSTOP al proceso que abre un cebo para escribir o que destruye documentos. Una señal tarda: con
muchos hilos, cada uno sigue hasta que el núcleo le entrega la parada, y lo que ya estaba en una escritura la termina;
y quien tenga la misma cuenta puede mandarle SIGCONT. Este freno cierra los dos huecos: el mismo instante en que el gate
para a un proceso, lo apunta en un mapa del núcleo y, desde ahí, el propio núcleo le niega (EPERM) escribir en un fichero
REGULAR, abrirlo para escribir, truncarlo, borrarlo, renombrarlo o proyectarlo en memoria compartida con escritura; a él
y a sus hijos directos (un cifrador que lanza un proceso por fichero). Aunque alguien lo reanude, no toca un fichero más.
Solo actúa sobre lo que el gate ya paró: no hay falsos positivos nuevos. Pipes, sockets y terminales no se tocan: la
sesión desde la que se lanzó sigue viva.

Programas LSM (ensamblados aquí, sin libbpf ni clang, como bpflsm.py) en los ganchos:
  file_permission (escribir), file_open (con FMODE_WRITE), path_truncate, file_truncate (≥ 6.2), inode_unlink,
  inode_rename y mmap_file (PROT_WRITE con MAP_SHARED). Los de escribir, abrir, borrar y renombrar son obligatorios; los
  demás, si existen y se sabe dónde van sus argumentos (BTF).
Mapas: `frozen` (tgid → hasta cuándo, en ns de CLOCK_MONOTONIC), `frozen_cg` (cgroup → hasta cuándo, solo mientras viva
su lanzador), `armed` (cuántos hay: sin ninguno, cada llamada paga una consulta a un array) y `hits` (tgid → escrituras
negadas). El plazo se renueva mientras el proceso viva y Arx no lo haya soltado; si el gate muere, el enlace se cierra y
todo queda abierto (sin pin en bpffs).
Necesita el LSM `bpf` activo (Debian 13 y Rocky 9 de serie; Ubuntu: `lsm=…,bpf` al arrancar) y BTF.
"""
from __future__ import annotations

import errno
import os
import struct
import threading
import time

from arx import config
from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import kept, vitals

HOOKS = {"permission": "bpf_lsm_file_permission", "open": "bpf_lsm_file_open", "unlink": "bpf_lsm_inode_unlink",
         "rename": "bpf_lsm_inode_rename", "truncate": "bpf_lsm_path_truncate",
         "ftruncate": "bpf_lsm_file_truncate", "mmap": "bpf_lsm_mmap_file"}
REQUIRED = ("permission", "open", "unlink", "rename")
RENAME_NEW_DEFAULT = 3   # inode_rename(old_dir, old_dentry, new_dir, new_dentry): la firma desde 5.7
# de dónde sale el inodo en cada gancho: (nombre del parámetro, qué es)
INODE_FROM = {"permission": ("file", "file"), "open": ("file", "file"), "ftruncate": ("file", "file"),
              "mmap": ("file", "file"), "unlink": ("dentry", "dentry"), "rename": ("old_dentry", "dentry"),
              "truncate": ("path", "path")}
# Enganchar cuesta de 30 ms (Debian 13) a 0,7 s (Rocky 9) y soltar ~0,8 s (sincronización del núcleo): nunca en el
# hilo que contesta al núcleo. Los ganchos poco frecuentes quedan enganchados siempre (con una consulta a un array si no
# hay nadie congelado); file_permission, el de cada read() y write() del sistema (0,3-0,5 µs más por llamada enganchado,
# medido), solo mientras haya alguien congelado, y se suelta tras IDLE_DETACH_S sin nadie.
ON_DEMAND = ("permission",)
LINKS_EVERY_S = 5.0            # sin nadie a quien frenar, cada cuánto se mira si ya se puede soltar el enganche
IDLE_DETACH_S = 60
MAY_WRITE = 0x2
FMODE_WRITE = 0x2
PROT_WRITE, MAP_SHARED = 0x2, 0x1
S_IFMT, S_IFREG, S_IFBLK = 0o170000, 0o100000, 0o060000
MAX_FROZEN = 1024
HOLD_NS = 15 * 60 * 10**9          # cada renovación da 15 min más; el gate renueva mientras siga vivo y frenado
NO_CG = (0, 1)                      # el cgroup raíz y «sin cgroup»: nunca se congelan enteros
HELPER_CURRENT_TASK_BTF = 158
# Un lanzador que no ancla el freno de su cgroup: la shell de una persona, sshd, cron (sin esto, la sesión entera no
# podría escribir ficheros hasta `arx undo`: revisión de rc8)
NOT_ANCHORS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "ash", "busybox", "sshd", "sshd-session", "su",
               "sudo", "login", "systemd", "tmux", "screen", "cron", "crond", "init", "runuser", "setsid"}


def ldx_h(dst, src, off):
    return b.insn(0x69, dst, src, off)


def lsh_imm(dst, imm):
    return b.insn(0x67, dst, 0, 0, imm)


def func_params(btf: b.BTF, func: str) -> list[str] | None:
    """Los nombres de los parámetros de una función del núcleo según su BTF (FUNC → FUNC_PROTO), o None.

    El núcleo marca algunos para el verificador con un sufijo (`file__nullable`, `x__ign`): va sin él, salvo que otro se
    llame ya así o que dos se quedasen con el mismo nombre. Con `__nullable` el verificador no deja leer de un puntero sin
    mirar antes si es nulo: los programas de Arx lo miran siempre."""
    tid = btf.find(btf.KIND_FUNC, func)
    if tid is None:
        return None
    proto = btf.types[tid][3]
    if not 0 < proto < len(btf.types):
        return None
    _n, kind, vlen, _s, at, _f = btf.types[proto]
    if kind != 13:
        return None
    names = [btf.name(struct.unpack_from("<II", btf.data, at + 8 * i)[0]) for i in range(vlen)]
    plain = [n.split("__")[0] or n for n in names]
    return [p if plain.count(p) == 1 else n for n, p in zip(names, plain)]


def offsets(btf: b.BTF) -> dict | None:
    """Ids de los ganchos que existen en ESTE núcleo, dónde va el inodo de cada uno y lo que sus filtros necesitan;
    None si falta lo obligatorio. El que existe pero no nombra lo que Arx lee de él queda en `incomplete`: se dice."""
    out = {"hooks": {}, "arg": {}, "f_mode": btf.member("file", "f_mode"), "f_inode": btf.member("file", "f_inode"),
           "i_mode": btf.member("inode", "i_mode"), "d_inode": btf.member("dentry", "d_inode"),
           "p_dentry": btf.member("path", "dentry"), "real_parent": btf.member("task_struct", "real_parent"),
           "tgid": btf.member("task_struct", "tgid"), "start_boottime": btf.member("task_struct", "start_boottime") or
           btf.member("task_struct", "real_start_time"),
           "group_leader": btf.member("task_struct", "group_leader")}
    if any(out[k] is None for k in ("f_mode", "f_inode", "i_mode", "d_inode", "p_dentry", "real_parent", "tgid",
                                    "start_boottime", "group_leader")):
        return None
    for hook, func in HOOKS.items():
        tid = btf.find(btf.KIND_FUNC, func)
        params = func_params(btf, func) or []
        name = INODE_FROM[hook][0]
        if tid is None:
            continue                                         # el núcleo no trae esa función: lo normal
        lack = [n for n in (name, *(("prot", "flags") if hook == "mmap" else ())) if n not in params]
        if lack:
            out.setdefault("incomplete", {})[hook] = ", ".join(lack)
            continue
        if hook == "mmap":
            out["mmap_prot"], out["mmap_flags"] = params.index("prot"), params.index("flags")
        if hook == "permission":
            out["perm_mask"] = params.index("mask") if "mask" in params else 1
        if hook == "rename":   # lo que había en el destino, si había algo; sin su nombre en el BTF, su sitio de siempre
            if "new_dentry" in params:
                out["rename_new"] = params.index("new_dentry")
            else:
                out["rename_new"] = RENAME_NEW_DEFAULT
                out.setdefault("assumed", []).append("inode_rename.new_dentry")
        out["hooks"][hook] = tid
        out["arg"][hook] = params.index(name)
    if any(k not in out["hooks"] for k in REQUIRED):
        return None
    return out


def _filter(hook: str, off: dict) -> list:
    """Lo que decide si esta llamada escribe en un fichero REGULAR o en un disco (r1 = ctx al entrar; r6 = ctx después);
    si no (un pipe, un socket, un terminal), se permite sin mirar mapas."""
    arg = 8 * off["arg"][hook]
    out = [b.mov_reg(6, 1)]
    if hook == "permission":
        out += [b.ldx_dw(2, 6, 8 * off["perm_mask"]), b.and_imm(2, MAY_WRITE), ("jeq_imm", 2, 0, "allow")]
    elif hook == "open":
        out += [b.ldx_dw(2, 6, arg), b.ldx_w(2, 2, off["f_mode"]), b.and_imm(2, FMODE_WRITE),
                ("jeq_imm", 2, 0, "allow")]
    elif hook == "mmap":
        out += [b.ldx_dw(2, 6, arg), ("jeq_imm", 2, 0, "allow"),            # sin fichero: memoria anónima
                b.ldx_dw(2, 6, 8 * off["mmap_prot"]), b.and_imm(2, PROT_WRITE), ("jeq_imm", 2, 0, "allow"),
                b.ldx_dw(2, 6, 8 * off["mmap_flags"]), b.and_imm(2, MAP_SHARED), ("jeq_imm", 2, 0, "allow")]
    if hook == "rename":
        # un renombre escribe en el fichero regular que mueve y en el que había en el destino, que sustituye
        out += _regular_dentry(off, arg, "regular", "dst")
        new = off.get("rename_new", RENAME_NEW_DEFAULT)
        out += ["dst", *_regular_dentry(off, 8 * new, "regular", "allow"), "regular"]
        return out
    # el inodo, y que sea un fichero regular (no un pipe, un socket o un terminal)
    out += [b.ldx_dw(2, 6, arg), ("jeq_imm", 2, 0, "allow")]
    kind = INODE_FROM[hook][1]
    if kind == "path":
        out += [b.ldx_dw(2, 2, off["p_dentry"]), ("jeq_imm", 2, 0, "allow")]
    if kind in ("dentry", "path"):
        out += [b.ldx_dw(2, 2, off["d_inode"])]
    else:
        out += [b.ldx_dw(2, 2, off["f_inode"])]
    out += [("jeq_imm", 2, 0, "allow"), ldx_h(3, 2, off["i_mode"]), b.and_imm(3, S_IFMT),
            ("jeq_imm", 3, S_IFREG, "regular"),
            ("jne_imm", 3, S_IFBLK, "allow"),      # un disco entero (un borrador o un cifrador de disco), también
            "regular"]
    return out


def _regular_dentry(off: dict, at: int, yes: str, no: str) -> list:
    """r6 = ctx: salta a `yes` si el dentry de ctx[at] tiene un fichero regular o un disco; si no, a `no`."""
    return [b.ldx_dw(2, 6, at), ("jeq_imm", 2, 0, no), b.ldx_dw(2, 2, off["d_inode"]), ("jeq_imm", 2, 0, no),
            ldx_h(3, 2, off["i_mode"]), b.and_imm(3, S_IFMT), ("jeq_imm", 3, S_IFREG, yes), ("jeq_imm", 3, S_IFBLK, yes),
            ("ja", no)]


def program(hook: str, off: dict, armed_fd: int, tgid_fd: int, cg_fd: int, hits_fd: int) -> bytes:
    """r7 = hasta cuándo (ns); r8 = la tarea que escribe. Nada parado (armed = 0): se permite con una sola consulta. Se
    frena a quien está en `frozen`; a sus hijos directos NACIDOS DESPUÉS del freno (un cifrador que lanza un proceso por
    fichero; nunca los workers que un servidor ya tenía); y en un cgroup de `frozen_cg`, solo a los procesos de esa
    misma cuenta nacidos después (nunca la shell de la persona ni otra cuenta en esa sesión). Valores: `frozen`
    [hasta, desde]; `frozen_cg` [hasta, desde, uid]; «desde» en ns de CLOCK_BOOTTIME, como task->start_boottime."""
    return b.assemble(_filter(hook, off) + [
        b.st_w(10, -20, 0),
        b.ld_map_fd(1, armed_fd), b.mov_reg(2, 10), b.add_imm(2, -20),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_dw(2, 0, 0),
        ("jeq_imm", 2, 0, "allow"),                 # nadie congelado
        b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, -4),
        b.ld_map_fd(1, tgid_fd), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "self"),
        b.call(HELPER_CURRENT_TASK_BTF),
        ("jeq_imm", 0, 0, "allow"),
        b.mov_reg(8, 0),
        b.ldx_dw(1, 8, off["real_parent"]),         # su padre: ¿está frenado?
        ("jeq_imm", 1, 0, "cgroup"),
        b.ldx_w(1, 1, off["tgid"]),
        b.stx_w(10, 1, -8),
        b.ld_map_fd(1, tgid_fd), b.mov_reg(2, 10), b.add_imm(2, -8),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "cgroup"),
        b.ldx_dw(2, 0, 8),                          # desde cuándo está frenado el padre
        b.ldx_dw(3, 8, off["group_leader"]),        # el nacimiento del PROCESO (su hilo principal), no del hilo
        ("jeq_imm", 3, 0, "cgroup"),
        b.ldx_dw(3, 3, off["start_boottime"]),
        ("jgt_reg", 2, 3, "cgroup"),                # este hijo ya existía: no es suyo
        b.ldx_dw(7, 0, 0),
        ("ja", "check"),
        "cgroup",
        b.call(b.HELPER_CGROUP_ID), b.stx_dw(10, 0, -16),
        b.ld_map_fd(1, cg_fd), b.mov_reg(2, 10), b.add_imm(2, -16),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_dw(2, 0, 8),
        b.ldx_dw(3, 8, off["group_leader"]),
        ("jeq_imm", 3, 0, "allow"),
        b.ldx_dw(3, 3, off["start_boottime"]),
        ("jgt_reg", 2, 3, "allow"),                 # ese proceso ya estaba en ese cgroup antes del freno
        b.ldx_w(9, 0, 16),                          # la cuenta del cgroup frenado
        b.ldx_dw(7, 0, 0),
        b.call(b.HELPER_UID_GID),
        lsh_imm(0, 32), b.rsh_imm(0, 32),
        ("jne_reg", 0, 9, "allow"),                 # otra cuenta en esa sesión: no
        ("ja", "check"),
        "self",
        b.ldx_dw(7, 0, 0),
        "check",
        b.call(b.HELPER_KTIME),
        ("jgt_reg", 0, 7, "allow"),                 # caducado: el gate dejó de renovarlo (o murió)
        b.ld_map_fd(1, hits_fd), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.call(b.HELPER_MAP_LOOKUP),                # escrituras negadas, por tgid de quien escribía
        ("jeq_imm", 0, 0, "first"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        ("ja", "deny"),
        "first",
        b.st_dw(10, -32, 1),
        b.ld_map_fd(1, hits_fd), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.mov_reg(3, 10), b.add_imm(3, -32), b.mov_imm(4, b.BPF_ANY),
        b.call(b.HELPER_MAP_UPDATE),
        "deny",
        *kept.refuse([b.mov_imm(0, -b.EPERM)], kept.FROZEN),
        "allow",
        b.mov_imm(0, 0),
        b.exit_(),
    ])


def _cg_has_procs(path: str | None) -> bool:
    """¿Le quedan procesos a ese cgroup? Sin ruta conocida, se da por vivo (lo suelta su lanzador o una persona). Desde
    la raíz abierta del árbol (selfprotect._cg_text): lo decide el gate."""
    from arx.modules import selfprotect
    if not path:
        return True
    try:
        return bool(selfprotect._cg_text(os.path.join(b.CGROUP_ROOT, path.strip("/"), "cgroup.procs"), 16).strip())
    except selfprotect.NoTree:
        return True          # sin la copia del árbol no se sabe: se da por vivo
    except OSError as e:
        # ya no está (ENOENT; ENODEV al leer uno quitado): suelto. Otra cosa (EMFILE, un montaje en el camino): vivo
        return e.errno not in (errno.ENOENT, errno.ENODEV)


def available() -> tuple[bool, str]:
    return b.available()


def _now_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def _boot_ns() -> int:
    """CLOCK_BOOTTIME, el reloj de task->start_boottime."""
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.clock_gettime_ns(clock) if clock is not None else time.monotonic_ns()


def _ticks(pid: int) -> int | None:
    """Cuándo nació, en ticks desde el arranque; None si no está."""
    got = _stat_tail(pid)
    return int(got[19]) if got is not None and len(got) > 19 and got[19].isdigit() else None


def _parent(pid: int) -> int:
    got = _stat_tail(pid)
    return int(got[1]) if got is not None and len(got) > 1 and got[1].isdigit() else 0


def _stat_tail(pid: int) -> list[str] | None:
    try:
        with open(f"/proc/{int(pid)}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return f.read(4096).rsplit(")", 1)[1].split()
    except (OSError, ValueError, IndexError):
        return None


def _cgroup_of(pid: int) -> tuple[str | None, int]:
    """(ruta, id) del cgroup de un proceso; (None, 0) si no se sabe."""
    try:
        with open(f"/proc/{int(pid)}/cgroup", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            path = next((ln[3:] for ln in f.read(8192).split("\n") if ln.startswith("0::")), None)
        return path, (b.cgroup_id(path) or 0 if path else 0)
    except (OSError, ValueError):
        return None, 0


class Brake:
    """En arx-gate: carga los programas, congela y suelta. Si no se puede (sin LSM bpf, sin BTF), lanza BpfError.
    Construirlo y cerrarlo tarda (verificador, sincronización del núcleo): hágase fuera del hilo que contesta al núcleo
    (Gate.brake_sync lo hace en su propio hilo)."""

    def __init__(self, btf_path: str = b.BTF_PATH):
        self.off = offsets(b.kernel_btf(btf_path))
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the hooks the kernel brake needs"))
        self.fds: list[int] = []
        self.links: dict[str, int] = {}
        self.attach_why: str | None = None
        self.stop = None
        try:
            self.armed_fd = b.map_create(4, 8, 1, b"arx_brk_armed", b.BPF_MAP_TYPE_ARRAY)
            self.fds.append(self.armed_fd)
            self.tgid_fd = b.map_create(4, 16, MAX_FROZEN, b"arx_brk_tgid")
            self.fds.append(self.tgid_fd)
            self.cg_fd = b.map_create(8, 24, MAX_FROZEN, b"arx_brk_cg")
            self.fds.append(self.cg_fd)
            self.hits_fd = b.map_create(4, 8, b.MAX_DENIED, b"arx_brk_hits")
            self.fds.append(self.hits_fd)
            self.hooks, self.progs = [], []
            for hook, btf_id in self.off["hooks"].items():   # verificados ya; se enganchan cuando toca
                fd, _log = b.prog_load(program(hook, self.off, self.armed_fd, self.tgid_fd, self.cg_fd,
                                               self.hits_fd), btf_id, f"arx_brk_{hook}"[:15].encode())
                self.fds.append(fd)
                self.progs.append(fd)
                self.hooks.append(hook)
            for hook, fd in zip(self.hooks, self.progs):
                if hook not in ON_DEMAND:
                    self.links[hook] = b.attach(fd)
        except BaseException:
            self.close()
            raise
        self.frozen: dict[int, dict] = {}       # tgid → {start, until, cg}
        self.frozen_cg: dict[int, dict] = {}    # cgroup → {until, path, anchors, seen}
        self.seen_hits: dict[int, int] = {}
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.idle_since = time.monotonic()
        self._count = 0
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self._links_loop, name="arx-kbrake", daemon=True)
        self.worker.start()

    def check(self) -> str | None:
        """Comprobado en el núcleo antes de decir que está listo: los ganchos de siempre, enganchados, y el de las
        escrituras (que se engancha cuando hay alguien frenado) se deja enganchar ahora. None si todo; si no, por qué.
        Enganchar y soltar tarda (ver IDLE_DETACH_S): en el hilo que lo carga, antes de que nadie lo use."""
        missing = [h for h in REQUIRED if h not in ON_DEMAND and h not in self.links]
        if missing:
            return "not hooked: " + ", ".join(missing)
        for hook, fd in zip(self.hooks, self.progs):
            if hook not in ON_DEMAND or hook in self.links:
                continue
            try:
                link = b.attach(fd)
            except b.BpfError as e:
                return f"{hook}: {e}"
            try:
                os.close(link)
            except OSError as e:
                return f"{hook}: {e}"
        return None

    def _links_loop(self) -> None:
        """Engancha file_permission en cuanto hay alguien congelado; lo suelta tras IDLE_DETACH_S sin nadie."""
        while not self.stop.is_set():
            self.wake.wait(LINKS_EVERY_S)
            self.wake.clear()
            if self.stop.is_set():
                break
            n = self._count
            for hook, fd in zip(self.hooks, self.progs):
                if hook not in ON_DEMAND:
                    continue
                try:
                    if n and hook not in self.links:
                        self.links[hook] = b.attach(fd)
                        self.attach_why = None
                    elif not n and hook in self.links and time.monotonic() - self.idle_since >= IDLE_DETACH_S:
                        os.close(self.links.pop(hook))
                except Exception as err:  # noqa: BLE001 - se cuenta, y se intenta otra vez en la vuelta siguiente
                    if n and hook not in self.links:
                        self.attach_why = f"{hook}: {err}"[:200]     # lo dice el estado
                    vitals.counted("kbrake.Brake._links_loop", err)

    def _armed(self) -> None:
        """El contador del núcleo, solo cuando cambia; al quedarse sin nadie empieza la cuenta para soltar. Y la lista
        de frenados, para quien va a reanudar uno (request_thaw)."""
        pids = sorted(self.frozen)
        if pids != getattr(self, "_published", None):
            self._published = pids
            try:
                config.write_json(frozen_path(), pids)
            except OSError:
                pass
        n = len(self.frozen) + len(self.frozen_cg)
        if n == self._count:
            return
        b.map_update(self.armed_fd, struct.pack("<I", 0), struct.pack("<Q", n))
        if not n:
            self.idle_since = time.monotonic()
        self._count = n
        self.wake.set()

    @property
    def engaged(self) -> bool:
        """¿Están enganchados todos (también el de las escrituras)?"""
        return all(h in self.links for h in self.hooks)

    def ready(self) -> bool:
        """¿Niega ya este freno todo lo que le toca? Con alguien frenado, también las escrituras (o se sabe que no se deja):
        hasta entonces sigue haciéndolo lo que dejó el gate anterior."""
        return self.engaged or not (self.frozen or self.frozen_cg) or self.attach_why is not None

    def freeze(self, pid: int, start=None, cgroup: int | None = None, cg_path: str | None = None,
               anchor: int | None = None, hold_ns: int = HOLD_NS, root: int | None = None,
               uid: int | None = None) -> bool:
        """Desde ya, el núcleo niega a ese proceso (y a sus hijos directos que nazcan después) escribir en ficheros
        regulares. Con `cgroup`, `uid` y un `anchor` (su lanzador, que no es una shell ni sshd), también a lo que esa
        cuenta lance en ese cgroup después, mientras el lanzador viva. Devuelve si quedó en el mapa."""
        if pid <= 1 or pid == os.getpid() or (pid not in self.frozen and len(self.frozen) >= MAX_FROZEN):
            return False
        until, since = _now_ns() + hold_ns, _boot_ns()
        if pid in self.frozen:   # frenado otra vez (otro cebo, el lanzador): sus hijos de desde la primera vez, siguen
            since = min(since, self.frozen[pid].get("since") or since)
        try:
            b.map_update(self.tgid_fd, struct.pack("<I", pid), struct.pack("<QQ", until, since))
            with self.lock:
                self.frozen[pid] = {"start": start, "until": until, "since": since, "cg": None,
                                    **({"root": root} if root else {})}
            if cgroup and anchor and uid is not None:
                self._freeze_cg(pid, cgroup, cg_path, until, anchor, uid, since)
            self._armed()
            return True
        except b.BpfError:
            return False

    def _freeze_cg(self, pid: int, cgroup: int, cg_path: str | None, until: int, anchor: int, uid: int,
                   since: int) -> None:
        if cgroup in NO_CG or (cgroup not in self.frozen_cg and len(self.frozen_cg) >= MAX_FROZEN):
            return
        rec = self.frozen_cg.get(cgroup)
        since = min(since, rec["since"]) if rec else since
        b.map_update(self.cg_fd, struct.pack("<Q", cgroup), struct.pack("<QQI4x", until, since, uid))
        with self.lock:
            rec = self.frozen_cg.setdefault(cgroup, {"until": until, "path": cg_path, "anchors": set(), "seen": set(),
                                                     "uid": uid, "since": since})
            rec["until"], rec["since"], rec["uid"] = until, since, uid
            rec.pop("left", None)                    # frenado por este gate: ya se renueva como los demás
            rec["anchors"] |= {anchor}
            rec["seen"] |= {pid}
            if cg_path:
                rec["path"] = cg_path
            self.frozen[pid]["cg"] = cgroup

    def follow(self, pid: int, cgroup: int, cg_path: str | None = None, uid: int | None = None) -> None:
        """El proceso frenado está ahora en otro cgroup (la contención lo movió a su scope propio, que solo tiene a él
        y a lo que lance): se frena también lo que nazca ahí de su cuenta, mientras él viva."""
        rec = self.frozen.get(pid)
        if rec is None or not cgroup or cgroup in NO_CG or rec.get("cg") == cgroup or uid is None:
            return
        try:
            self._freeze_cg(pid, cgroup, cg_path, rec["until"], pid, uid, rec["since"])
        except b.BpfError:
            return
        self._armed()

    def inherit(self, tgid_fd: int | None, cg_fd: int | None, parent=None) -> int:
        """Lo que el gate anterior tenía frenado y sigue en plazo, en los mapas de este antes de que releve a aquel: nada se
        suelta por haber vuelto. Un proceso se lleva como cualquier frenado (si es el mismo: nació antes de que lo
        frenaran); un cgroup, hasta su plazo, sin renovar mientras nadie lo vuelva a frenar. Cuántos."""
        now, tick = _now_ns(), 2 * b.NSEC_PER_TICK
        procs = b.map_items(tgid_fd, 4, 16, MAX_FROZEN) if tgid_fd is not None else {}
        groups = b.map_items(cg_fd, 8, 24, MAX_FROZEN) if cg_fd is not None else {}
        n = 0
        for k, v in groups.items():
            (cg,), (until, since, uid) = struct.unpack("<Q", k), struct.unpack("<QQI4x", v)
            if until <= now or cg in self.frozen_cg or len(self.frozen_cg) >= MAX_FROZEN:
                continue
            b.map_update(self.cg_fd, k, v)
            with self.lock:
                self.frozen_cg[cg] = {"until": until, "path": None, "anchors": set(), "seen": set(), "uid": uid,
                                      "since": since, "left": True}
            n += 1
        for k, v in procs.items():
            (pid,), (until, since) = struct.unpack("<I", k), struct.unpack("<QQ", v)
            start = _ticks(pid)
            if until <= now or start is None or start * b.NSEC_PER_TICK > since + tick or pid in self.frozen or \
                    len(self.frozen) >= MAX_FROZEN:
                continue
            b.map_update(self.tgid_fd, k, v)
            path, cg = _cgroup_of(pid)
            with self.lock:
                self.frozen[pid] = {"start": start, "until": until, "since": since, "cg": cg if cg in self.frozen_cg else None}
                if cg in self.frozen_cg and self.frozen_cg[cg].get("left"):
                    self.frozen_cg[cg]["seen"].add(pid)
                    self.frozen_cg[cg]["path"] = path
            n += 1
        for pid, rec in list(self.frozen.items()):   # de quién descienden, para soltarlos con él
            up, seen = (parent or _parent)(pid), {pid}
            while up and up not in seen and len(seen) < 64:
                if up in self.frozen and "root" not in rec:
                    rec["root"] = self.frozen[up].get("root") or up
                    break
                seen.add(up)
                up = (parent or _parent)(up)
        self._armed()
        return n

    def _drop_cg(self, cgroup: int) -> None:
        b.map_delete(self.cg_fd, struct.pack("<Q", cgroup))
        with self.lock:
            self.frozen_cg.pop(cgroup, None)

    def thaw(self, pid: int, released: bool = True) -> None:
        """Lo suelta. `released` (Arx lo reanudó, una persona lo aceptó): también los cgroups que se frenaron por él y
        los descendientes que se frenaron por él."""
        with self.lock:
            self.frozen.pop(pid, None)
            kids = [p for p, r in self.frozen.items() if r.get("root") == pid] if released else []
        b.map_delete(self.tgid_fd, struct.pack("<I", pid))
        b.map_delete(self.hits_fd, struct.pack("<I", pid))
        self.seen_hits.pop(pid, None)
        if released:
            for cg, rec in list(self.frozen_cg.items()):
                if pid in rec["seen"]:
                    self._drop_cg(cg)
            for k in kids:
                self.thaw(k, released=True)
        self._armed()

    def refresh(self, alive, cg_alive=None, pid_alive=None) -> list[int]:
        """Renueva el plazo de lo que sigue y suelta lo que ya no: un proceso que murió (`alive(pid, start)`); un cgroup
        sin lanzadores ni procesos frenados vivos (`pid_alive(pid)`), o sin procesos (`cg_alive(path)`). Devuelve los
        procesos soltados."""
        gone = [p for p, r in self.frozen.items() if not alive(p, r.get("start"))]
        for p in gone:
            self.thaw(p, released=False)
        cg_alive = cg_alive or _cg_has_procs
        pid_alive = pid_alive or (lambda p: os.path.exists(f"/proc/{p}"))
        for cg, rec in list(self.frozen_cg.items()):
            if rec.get("left"):                      # del gate anterior: hasta su plazo
                if rec["until"] <= _now_ns() or (rec.get("path") and not cg_alive(rec["path"])):
                    self._drop_cg(cg)
                continue
            rec["anchors"] = {p for p in rec["anchors"] if pid_alive(p)}
            if not rec["anchors"] or not cg_alive(rec.get("path")):
                self._drop_cg(cg)
        until = _now_ns() + HOLD_NS
        for p, r in self.frozen.items():
            if r["until"] - _now_ns() < HOLD_NS // 2:
                b.map_update(self.tgid_fd, struct.pack("<I", p), struct.pack("<QQ", until, r["since"]))
                r["until"] = until
        for cg, rec in self.frozen_cg.items():
            if not rec.get("left") and rec["until"] - _now_ns() < HOLD_NS // 2:
                b.map_update(self.cg_fd, struct.pack("<Q", cg), struct.pack("<QQI4x", until, rec["since"], rec["uid"]))
                rec["until"] = until
        self._armed()
        return gone

    def denied(self) -> dict[int, int]:
        """Escrituras negadas desde la última vez, por tgid de quien escribía."""
        out = {}
        for k, v in b.map_items(self.hits_fd, 4, 8).items():
            tgid, n = struct.unpack("<I", k)[0], struct.unpack("<Q", v[:8])[0]
            new = n - self.seen_hits.get(tgid, 0)
            if new > 0:
                self.seen_hits[tgid] = n
                out[tgid] = new
        return out

    def close(self, stays: bool = False) -> None:
        """`stays`: lo fijado sigue negando sin este gate; quien vaya a reanudar a uno tiene que saberlo todavía."""
        try:
            if not stays:
                config.write_json(frozen_path(), [])   # sin freno no hay a quién esperar
        except OSError:
            pass
        if self.stop is not None:
            self.stop.set()
            self.wake.set()
            self.worker.join(timeout=10)
        b.close_fds(self.fds, links=list(self.links.values()))
        self.links = {}
        self.fds = []


# ── soltar: lo que Arx va a reanudar (arx undo, un escritor conocido, el vigía que al final no congela) se pide aquí
# ANTES del SIGCONT, y el gate lo suelta en el núcleo y lo confirma (si no, el proceso reanudado chocaría con EPERM y
# saldría un aviso falso de cómplice). Bajo cerrojo entre procesos; cada petición con su id, confirmada por id.
THAW_MAX = 256
THAW_KEEP_S = 3600
THAW_WAIT_S = 3.0


def thaw_path():
    return config.state_dir() / "kbrake-thaw.json"


def acked_path():
    return config.state_dir() / "kbrake-acked.json"


def frozen_path():
    """Los tgid frenados ahora (lo escribe el gate cuando cambia): quien va a reanudar uno sabe si debe esperar."""
    return config.state_dir() / "kbrake-frozen.json"


def still_path():
    """Los tgid que el gate retiene parados (resumeguard): para reanudarlos hay que pedirlo y esperar, como con el freno."""
    return config.state_dir() / "kbrake-still.json"


def request_thaw(pids, births: dict | None = None, wait_s: float = THAW_WAIT_S) -> bool:
    """Estos procesos ya no deben quedar frenados. Con el freno activo, espera (hasta `wait_s`) a que el gate confirme
    que los soltó: llámese ANTES de mandarles SIGCONT. Devuelve si quedó confirmado (o si no hacía falta)."""
    pids = [int(p) for p in pids if isinstance(p, int) and p > 1]
    if not pids:
        return True
    now = time.time()
    ids = []
    try:
        with config.locked("kbrake"):
            cur = [e for e in (config.read_json(thaw_path(), []) or []) if isinstance(e, dict)
                   and now - float(e.get("at") or 0) < THAW_KEEP_S]
            for p in pids:
                rid = f"{time.time_ns()}-{os.getpid()}-{p}"
                ids.append(rid)
                cur.append({"id": rid, "pid": p, "start": (births or {}).get(str(p)), "at": now})
            config.write_json(thaw_path(), cur[-THAW_MAX:])
    except OSError:
        return False
    # se escribe siempre (el estado del gate puede ir por detrás); se espera solo si alguno está frenado o retenido
    braked = {*(config.read_json(frozen_path(), []) or []), *(config.read_json(still_path(), []) or [])}
    if not braked & set(pids):
        return True
    end = time.monotonic() + max(0.0, wait_s)
    while True:
        done = set(config.read_json(acked_path(), []) or [])
        if all(i in done for i in ids):
            return True
        if time.monotonic() >= end:
            return False
        time.sleep(0.05)


def pending_thaws(done: set) -> list[dict]:
    """Las peticiones aún sin atender (por id)."""
    try:
        return [e for e in (config.read_json(thaw_path(), []) or []) if isinstance(e, dict)
                and e.get("id") and e["id"] not in done]
    except (OSError, ValueError, TypeError):
        return []


def ack(ids: list[str]) -> None:
    with config.locked("kbrake"):
        cur = list(config.read_json(acked_path(), []) or [])
        cur += [i for i in ids if i not in cur]
        config.write_json(acked_path(), cur[-THAW_MAX * 2:])


def settings(cfg: dict | None) -> dict:
    """`ransomware.kernel_brake`: «auto» (por defecto: si el núcleo lo permite) u «off»."""
    r = (cfg or {}).get("ransomware") if isinstance((cfg or {}).get("ransomware"), dict) else {}
    v = str(r.get("kernel_brake", "auto")).lower()
    return {"enabled": v not in ("off", "false", "0", "no")}
