"""Arx · kbrake — el freno en el núcleo para lo que Arx ya paró por ransomware (rc8, 3c)

El gate para con SIGSTOP al proceso que abre un cebo para escribir o que destruye documentos. Una señal tarda: con
muchos hilos, cada uno sigue hasta que el núcleo le entrega la parada, y lo que ya estaba en una escritura la termina;
y quien tenga la misma cuenta puede mandarle SIGCONT. Este freno cierra los dos huecos: el mismo instante en que el gate
para a un proceso, lo apunta en un mapa del núcleo y, desde ahí, el propio núcleo le niega (EPERM) escribir en un fichero,
abrirlo para escribir, truncarlo, borrarlo, renombrarlo o proyectarlo en memoria compartida con escritura. Aunque alguien
lo reanude, no toca un byte más. Solo actúa sobre lo que el gate ya paró: no hay falsos positivos nuevos.

Programas LSM (ensamblados aquí, sin libbpf ni clang, como bpflsm.py) en los ganchos:
  file_permission (escribir), file_open (con FMODE_WRITE), path_truncate, file_truncate (≥ 6.2), inode_unlink,
  inode_rename y mmap_file (PROT_WRITE con MAP_SHARED). Los cuatro primeros que el núcleo tenga y los de borrar y
  renombrar son obligatorios; los demás, si existen.
Mapas: `frozen` (tgid → hasta cuándo, en ns de CLOCK_MONOTONIC), `frozen_cg` (cgroup de una sesión → hasta cuándo: un
cifrador que lanza un proceso por fichero), `armed` (cuántos hay: sin ninguno, cada escritura del sistema paga una sola
consulta a un array) y `hits` (escrituras negadas). El plazo se renueva mientras el proceso siga parado y Arx no lo haya
soltado; si el gate muere, el enlace se cierra y todo queda abierto (sin pin en bpffs).
Necesita el LSM `bpf` activo (Debian 13 y Rocky 9 de serie; Ubuntu: `lsm=…,bpf` al arrancar) y BTF.
"""
from __future__ import annotations

import os
import struct
import threading
import time

from arx import config
from arx.i18n import tr
from arx.modules import bpflsm as b

HOOKS = {"permission": "bpf_lsm_file_permission", "open": "bpf_lsm_file_open", "unlink": "bpf_lsm_inode_unlink",
         "rename": "bpf_lsm_inode_rename", "truncate": "bpf_lsm_path_truncate",
         "ftruncate": "bpf_lsm_file_truncate", "mmap": "bpf_lsm_mmap_file"}
REQUIRED = ("permission", "open", "unlink", "rename")
# Enganchar cuesta de 30 ms (Debian 13) a 0,7 s (Rocky 9) y soltar ~0,8 s (sincronización del núcleo): nunca en el
# hilo que contesta al núcleo. Los ganchos poco frecuentes quedan enganchados siempre (con una consulta a un array si no
# hay nadie congelado); file_permission, el de cada read() y write() del sistema (0,3-0,5 µs más por llamada enganchado,
# medido), solo mientras haya alguien congelado, y se suelta tras IDLE_DETACH_S sin nadie.
ON_DEMAND = ("permission",)
IDLE_DETACH_S = 60
MAY_WRITE = 0x2
FMODE_WRITE = 0x2
PROT_WRITE, MAP_SHARED = 0x2, 0x1
MAX_FROZEN = 1024
HOLD_NS = 15 * 60 * 10**9          # cada renovación da 15 min más; el gate renueva mientras siga parado
NO_CG = (0, 1)                      # el cgroup raíz y «sin cgroup»: nunca se congelan enteros


def func_params(btf: b.BTF, func: str) -> list[str] | None:
    """Los nombres de los parámetros de una función del núcleo según su BTF (FUNC → FUNC_PROTO), o None."""
    tid = btf.find(btf.KIND_FUNC, func)
    if tid is None:
        return None
    proto = btf.types[tid][3]
    if not 0 < proto < len(btf.types):
        return None
    _n, kind, vlen, _s, at, _f = btf.types[proto]
    if kind != 13:
        return None
    return [btf.name(struct.unpack_from("<II", btf.data, at + 8 * i)[0]) for i in range(vlen)]


def offsets(btf: b.BTF) -> dict | None:
    """Ids de los ganchos que existen en ESTE núcleo y lo que sus filtros necesitan; None si falta lo obligatorio."""
    hooks = {k: btf.find(btf.KIND_FUNC, v) for k, v in HOOKS.items()}
    if any(hooks.get(k) is None for k in REQUIRED):
        return None
    out = {"hooks": {k: v for k, v in hooks.items() if v is not None}, "f_mode": btf.member("file", "f_mode")}
    if out["f_mode"] is None:
        return None
    params = func_params(btf, HOOKS["mmap"]) or []
    if "mmap" in out["hooks"] and {"prot", "flags"} <= set(params):
        out["mmap_prot"], out["mmap_flags"] = params.index("prot"), params.index("flags")
    else:
        out["hooks"].pop("mmap", None)   # sin saber dónde van prot y flags en este núcleo, ese gancho no
    perm = func_params(btf, HOOKS["permission"]) or []
    out["perm_mask"] = perm.index("mask") if "mask" in perm else 1
    return out


def _filter(hook: str, off: dict) -> list:
    """Lo que decide si esta llamada escribe (r1 = ctx al entrar): si no escribe, se permite sin mirar mapas."""
    if hook == "permission":
        return [b.ldx_dw(2, 1, 8 * off["perm_mask"]), b.and_imm(2, MAY_WRITE), ("jeq_imm", 2, 0, "allow")]
    if hook == "open":
        return [b.ldx_dw(2, 1, 0), b.ldx_w(2, 2, off["f_mode"]), b.and_imm(2, FMODE_WRITE),
                ("jeq_imm", 2, 0, "allow")]
    if hook == "mmap":
        return [b.ldx_dw(2, 1, 0), ("jeq_imm", 2, 0, "allow"),            # sin fichero: memoria anónima
                b.ldx_dw(2, 1, 8 * off["mmap_prot"]), b.and_imm(2, PROT_WRITE), ("jeq_imm", 2, 0, "allow"),
                b.ldx_dw(2, 1, 8 * off["mmap_flags"]), b.and_imm(2, MAP_SHARED), ("jeq_imm", 2, 0, "allow")]
    return []                                                              # borrar, renombrar, truncar: siempre


def program(hook: str, off: dict, armed_fd: int, tgid_fd: int, cg_fd: int, hits_fd: int) -> bytes:
    """r7 = hasta cuándo (ns). Nada parado (armed = 0): se permite con una sola consulta."""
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
        ("jne_imm", 0, 0, "found"),
        b.call(b.HELPER_CGROUP_ID), b.stx_dw(10, 0, -16),
        b.ld_map_fd(1, cg_fd), b.mov_reg(2, 10), b.add_imm(2, -16),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "found",
        b.ldx_dw(7, 0, 0),                          # hasta cuándo
        b.call(b.HELPER_KTIME),
        ("jgt_reg", 0, 7, "allow"),                 # caducado: el gate dejó de renovarlo (o murió)
        b.st_w(10, -20, 0),
        b.ld_map_fd(1, hits_fd), b.mov_reg(2, 10), b.add_imm(2, -20),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "deny"),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),  # una escritura negada más
        "deny",
        b.mov_imm(0, -b.EPERM),
        b.exit_(),
        "allow",
        b.mov_imm(0, 0),
        b.exit_(),
    ])


def _cg_has_procs(path: str | None) -> bool:
    """¿Le quedan procesos a ese cgroup? Sin ruta conocida, se da por vivo (lo suelta el plazo o una persona)."""
    if not path:
        return True
    try:
        with open(os.path.join(b.CGROUP_ROOT, path.strip("/"), "cgroup.procs"), encoding="ascii") as f:
            return bool(f.read(16).strip())
    except OSError:
        return False


def available() -> tuple[bool, str]:
    return b.available()


def _now_ns() -> int:
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


class Brake:
    """En arx-gate: carga los programas, congela y suelta. Si no se puede (sin LSM bpf, sin BTF), lanza BpfError."""

    def __init__(self, btf_path: str = b.BTF_PATH):
        with open(btf_path, "rb") as f:
            self.off = offsets(b.BTF(f.read()))
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the hooks the kernel brake needs"))
        self.fds: list[int] = []
        try:
            self.armed_fd = b.map_create(4, 8, 1, b"arx_brk_armed", b.BPF_MAP_TYPE_ARRAY)
            self.fds.append(self.armed_fd)
            self.tgid_fd = b.map_create(4, 8, MAX_FROZEN, b"arx_brk_tgid")
            self.fds.append(self.tgid_fd)
            self.cg_fd = b.map_create(8, 8, MAX_FROZEN, b"arx_brk_cg")
            self.fds.append(self.cg_fd)
            self.hits_fd = b.map_create(4, 8, 1, b"arx_brk_hits", b.BPF_MAP_TYPE_ARRAY)
            self.fds.append(self.hits_fd)
            self.hooks, self.progs = [], []
            for hook, btf_id in self.off["hooks"].items():   # verificados ya; se enganchan solo cuando hace falta
                fd, _log = b.prog_load(program(hook, self.off, self.armed_fd, self.tgid_fd, self.cg_fd,
                                               self.hits_fd), btf_id, f"arx_brk_{hook}"[:15].encode())
                self.fds.append(fd)
                self.progs.append(fd)
                self.hooks.append(hook)
        except BaseException:
            self.close()
            raise
        self.frozen: dict[int, dict] = {}       # tgid → {start, until, cg}
        self.frozen_cg: dict[int, int] = {}     # cgroup → hasta cuándo
        self.seen_hits = 0
        self.links: dict[str, int] = {}
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.idle_since = time.monotonic()
        try:
            for hook, fd in zip(self.hooks, self.progs):
                if hook not in ON_DEMAND:
                    self.links[hook] = b.attach(fd)
        except BaseException:
            self.close()
            raise
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self._links_loop, name="arx-kbrake", daemon=True)
        self.worker.start()

    def _links_loop(self) -> None:
        """Engancha file_permission en cuanto hay alguien congelado; lo suelta tras IDLE_DETACH_S sin nadie."""
        while not self.stop.is_set():
            self.wake.wait(5)
            self.wake.clear()
            if self.stop.is_set():
                break
            with self.lock:
                n = len(self.frozen) + len(self.frozen_cg)
            for hook, fd in zip(self.hooks, self.progs):
                if hook not in ON_DEMAND:
                    continue
                if n and hook not in self.links:
                    try:
                        self.links[hook] = b.attach(fd)
                    except b.BpfError:
                        pass
                elif not n and hook in self.links and time.monotonic() - self.idle_since >= IDLE_DETACH_S:
                    try:
                        os.close(self.links.pop(hook))
                    except OSError:
                        pass

    def _armed(self) -> None:
        n = len(self.frozen) + len(self.frozen_cg)
        b.map_update(self.armed_fd, struct.pack("<I", 0), struct.pack("<Q", n))
        if not n:
            self.idle_since = time.monotonic()
        self.wake.set()

    @property
    def engaged(self) -> bool:
        """¿Están enganchados todos (también el de las escrituras)?"""
        return all(h in self.links for h in self.hooks)

    def freeze(self, pid: int, start=None, cgroup: int | None = None, hold_ns: int = HOLD_NS,
               cg_path: str | None = None) -> bool:
        """Desde ya, el núcleo niega escribir a ese proceso (y a todo su cgroup si se da: una sesión que lanza un
        proceso por fichero). Devuelve si quedó en el mapa (la escritura en ficheros ya abiertos se niega en cuanto el
        hilo de enganche llega: de 30 ms a 0,7 s; abrir, truncar, borrar y renombrar, al instante)."""
        if pid <= 1 or pid == os.getpid() or len(self.frozen) >= MAX_FROZEN:
            return False
        until = _now_ns() + hold_ns
        try:
            b.map_update(self.tgid_fd, struct.pack("<I", pid), struct.pack("<Q", until))
            with self.lock:
                self.frozen[pid] = {"start": start, "until": until, "cg": None}
            if cgroup:
                self._freeze_cg(pid, cgroup, cg_path, until)
            self._armed()
            return True
        except b.BpfError:
            return False

    def _freeze_cg(self, pid: int, cgroup: int, cg_path: str | None, until: int) -> None:
        if cgroup in NO_CG or (cgroup not in self.frozen_cg and len(self.frozen_cg) >= MAX_FROZEN):
            return
        b.map_update(self.cg_fd, struct.pack("<Q", cgroup), struct.pack("<Q", until))
        with self.lock:
            rec = self.frozen_cg.setdefault(cgroup, {"until": until, "path": cg_path, "origins": set(), "seen": set()})
            rec["until"], rec["origins"], rec["seen"] = until, rec["origins"] | {pid}, rec["seen"] | {pid}
            if cg_path:
                rec["path"] = cg_path
            self.frozen[pid]["cg"] = cgroup

    def follow(self, pid: int, cgroup: int, cg_path: str | None = None) -> None:
        """El proceso frenado está ahora en otro cgroup (la contención lo movió a su scope): se frena también ese, para
        que lo que lance después siga sin poder escribir. El de antes sigue frenado mientras tenga procesos."""
        rec = self.frozen.get(pid)
        if rec is None or not cgroup or cgroup in NO_CG or rec.get("cg") == cgroup:
            return
        try:
            self._freeze_cg(pid, cgroup, cg_path, rec["until"])
        except b.BpfError:
            return
        self._armed()

    def _drop_cg(self, cgroup: int) -> None:
        b.map_delete(self.cg_fd, struct.pack("<Q", cgroup))
        with self.lock:
            self.frozen_cg.pop(cgroup, None)

    def thaw(self, pid: int, released: bool = True) -> None:
        """Lo suelta. `released` (Arx lo reanudó, una persona lo aceptó): también los cgroups que se frenaron por él.
        Si solo murió, sus cgroups siguen frenados mientras tengan procesos (el padre de un cifrador que lanza un
        proceso por fichero sigue ahí y lanzaría otro)."""
        with self.lock:
            self.frozen.pop(pid, None)
        b.map_delete(self.tgid_fd, struct.pack("<I", pid))
        for cg, rec in list(self.frozen_cg.items()):
            rec["origins"].discard(pid)
            if released and pid in rec["seen"] and not rec["origins"]:   # Arx lo soltó: su sesión también, aunque
                self._drop_cg(cg)                                           # el origen ya no viva (si nadie más la frena)
        self._armed()

    def refresh(self, alive, cg_alive=None) -> list[int]:
        """Renueva el plazo de lo que sigue y suelta lo que ya no: un proceso que murió (`alive(pid, start)`), un cgroup
        sin procesos (`cg_alive(path)`, por defecto su cgroup.procs). Devuelve los procesos soltados."""
        gone = [p for p, r in self.frozen.items() if not alive(p, r.get("start"))]
        for p in gone:
            self.thaw(p, released=False)
        cg_alive = cg_alive or _cg_has_procs
        for cg, rec in list(self.frozen_cg.items()):
            if not rec["origins"] and not cg_alive(rec.get("path")):
                self._drop_cg(cg)
        until = _now_ns() + HOLD_NS
        for p, r in self.frozen.items():
            if r["until"] - _now_ns() < HOLD_NS // 2:
                b.map_update(self.tgid_fd, struct.pack("<I", p), struct.pack("<Q", until))
                r["until"] = until
        for cg, rec in self.frozen_cg.items():
            if rec["until"] - _now_ns() < HOLD_NS // 2:
                b.map_update(self.cg_fd, struct.pack("<Q", cg), struct.pack("<Q", until))
                rec["until"] = until
        self._armed()
        return gone

    def release_cgroups(self) -> None:
        """Lo que quedó frenado sin su proceso de origen: Arx lo soltó todo (arx undo de esa contención)."""
        for cg, rec in list(self.frozen_cg.items()):
            if not rec["origins"]:
                self._drop_cg(cg)
        self._armed()

    def denied(self) -> int:
        """Escrituras negadas desde la última vez."""
        try:
            v = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.hits_fd, struct.pack("<I", 0), b"\0" * 8)
        except b.BpfError:
            return 0
        n = struct.unpack("<Q", v[:8])[0]
        new, self.seen_hits = max(0, n - self.seen_hits), n
        return new

    def close(self) -> None:
        if getattr(self, "stop", None) is not None:
            self.stop.set()
            self.wake.set()
            self.worker.join(timeout=10)
        for fd in list(getattr(self, "links", {}).values()):
            try:
                os.close(fd)
            except OSError:
                pass
        self.links = {}
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


# ── soltar: lo que Arx reanuda (arx undo, un escritor conocido, el vigía que al final no congela) lo apunta aquí, y el
# gate lo suelta en el núcleo en un par de segundos. Lo que muere se suelta solo.
THAW_MAX = 256
THAW_KEEP_S = 3600


def thaw_path():
    return config.state_dir() / "kbrake-thaw.json"


def request_thaw(pids, births: dict | None = None) -> None:
    """Desde el guardián (o cualquier proceso de Arx): estos procesos ya no deben quedar frenados."""
    pids = [int(p) for p in pids if isinstance(p, int) and p > 1]
    if not pids:
        return
    now = time.time()
    try:
        cur = [e for e in (config.read_json(thaw_path(), []) or []) if isinstance(e, dict)
               and now - float(e.get("at") or 0) < THAW_KEEP_S]
        cur += [{"pid": p, "start": (births or {}).get(str(p)), "at": now} for p in pids]
        config.write_json(thaw_path(), cur[-THAW_MAX:])
    except OSError:
        pass


def pending_thaws(since: float) -> list[dict]:
    try:
        return [e for e in (config.read_json(thaw_path(), []) or []) if isinstance(e, dict)
                and float(e.get("at") or 0) > since]
    except (OSError, ValueError, TypeError):
        return []


def settings(cfg: dict | None) -> dict:
    """`ransomware.kernel_brake`: «auto» (por defecto: si el núcleo lo permite) u «off»."""
    r = (cfg or {}).get("ransomware") if isinstance((cfg or {}).get("ransomware"), dict) else {}
    v = str(r.get("kernel_brake", "auto")).lower()
    return {"enabled": v not in ("off", "false", "0", "no")}
