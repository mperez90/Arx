"""Arx · ownmark — la marca de red de Arx vale solo en los sockets que abrió el guardián (0.1.2, arxid).

Las cadenas de Arx aceptan primero lo de los sockets de su servicio que llevan su marca (selfnet): así ningún bloqueo toca
sus canales. Qué socket es de Arx no lo dice la marca, que es un número: lo dice el guardián. Antes de marcar uno, apunta
su cookie (el número único que el núcleo da a cada socket y no repite) en un mapa que solo tiene él, y un programa
cgroup_skb enganchado a su cgroup descarta, en los dos sentidos, lo que lleve la marca en un socket sin apuntar.

  · La regla que exime pone la marca en el propio paquete, y el programa, que va después en los dos sentidos, mira esa
    además de la del socket: lo que eximió la regla es lo que se juzga aquí. Un socket descartado lo sigue estando.
  · El gate guarda también los enlaces, los programas y los mapas (LinkHold): siguen puestos mientras el guardián
    arranca otra vez. El nuevo engancha los suyos, el gate suelta los de antes y solo entonces se marca el primer socket.
  · Solo ve lo de su propio cgroup, y solo descarta lo marcado sin apuntar: lo demás sale como siempre.
  · La marca y la exención van juntas con el programa: hasta que esté enganchado, los sockets de Arx salen como los de
    cualquiera. Se vuelve a intentar en cada barrido, y lo dicen un aviso y `arx doctor`.
  · Un socket que no se puede apuntar no se marca: sale sin exención, nunca descartado. Tampoco uno MPTCP: sus subflujos
    son otros sockets, que abre el núcleo.
"""
from __future__ import annotations

import errno
import os
import socket
import struct
import threading

from arx.modules import bpflsm as b
from arx.modules import vitals

BPF_PROG_TYPE_CGROUP_SKB = 8
BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_EGRESS = 0, 1
BPF_PROG_QUERY, BPF_LINK_CREATE, BPF_LINK_GET_FD_BY_ID = 16, 28, 30
BPF_LINK_TYPE_CGROUP = 3
BPF_MAP_TYPE_LRU_HASH = 9
HELPER_SOCKET_COOKIE, HELPER_SK_FULLSOCK = 46, 95
SKB_MARK, SKB_IFINDEX, SKB_SK = 8, 40, 168  # struct __sk_buff: mark, ifindex, sk
LOOPBACK = 1               # el número de `lo` en cualquier espacio de red
SOCK_MARK = 16             # struct bpf_sock: mark
SO_PROTOCOL, SO_COOKIE = 38, 57
IPPROTO_MPTCP = 262
GRANTS_MAX = 8192          # LRU: un socket en uso se consulta en cada paquete, así que salen antes los que no lo están
LRU_PER_CPU = 256          # el núcleo reserva 128 huecos por procesador: por debajo, recicla los recientes sin estar lleno
DROPPED_MAX = 1024
CGROUP_FS = "/sys/fs/cgroup"
NAMES = {BPF_CGROUP_INET_EGRESS: b"arx_own_out", BPF_CGROUP_INET_INGRESS: b"arx_own_in"}
NO_CGROUP = "no cgroup of its own"

_lock = threading.Lock()
# live: los programas de este proceso; earlier: los de un guardián anterior, aún enganchados; ran: start() se llamó aquí
# rule: ¿aceptó nftables la regla que exime? (None: no se ha puesto)
_state: dict = {"live": None, "why": None, "seen": {}, "earlier": [], "ran": False, "told": None, "rule": None}


def program(mark: int, grants_fd: int, dropped_fd: int, ingress: bool = False) -> bytes:
    """r6 = skb, r7 = su socket, [r10-8] = la cookie. 1 deja pasar, 0 descarta. A la entrada por `lo`, la marca del paquete
    es la de quien lo envió (ya se juzgó al salir), no la de quien lo recibe: ahí solo cuenta la del socket."""
    local = [b.ldx_w(2, 6, SKB_IFINDEX), ("jeq_imm", 2, LOOPBACK, "pass")] if ingress else []
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(1, 6, SKB_SK), ("jeq_imm", 1, 0, "pass"),
        b.call(HELPER_SK_FULLSOCK), ("jeq_imm", 0, 0, "pass"),
        b.mov_reg(7, 0),
        b.mov_reg(1, 6), b.call(HELPER_SOCKET_COOKIE), b.stx_dw(10, 0, -8),
        b.ld_map_fd(1, dropped_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "again"),
        b.ldx_w(2, 7, SOCK_MARK), ("jeq_imm", 2, mark, "marked"),
        b.ldx_w(2, 6, SKB_MARK), ("jne_imm", 2, mark, "pass"), *local,
        "marked",
        b.ld_map_fd(1, grants_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "pass"),
        b.st_dw(10, -16, 1),
        b.ld_map_fd(1, dropped_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.mov_reg(3, 10), b.add_imm(3, -16),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "drop"),
        "again", b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
        "drop", b.mov_imm(0, 0), b.exit_(),
        "pass", b.mov_imm(0, 1), b.exit_()])


def _link(prog_fd: int, cg_fd: int, kind: int) -> int:
    return b._sys(BPF_LINK_CREATE, b._attr([(0, "I", prog_fd), (4, "I", cg_fd), (8, "I", kind), (12, "I", 0)]))


def _cpus(path: str = "/sys/devices/system/cpu/possible") -> int:
    """Los procesadores que puede llegar a tener («0-7»): con los que el núcleo reparte un mapa LRU."""
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            return int(f.read().strip().replace(",", "-").split("-")[-1]) + 1
    except (OSError, ValueError):
        return os.cpu_count() or 1


def _open_cgroup(cgroup_dir: str) -> int:
    """El cgroup donde se engancha, abierto desde la copia del árbol (selfprotect._cg_opendir): un montaje encima de la
    ruta no lo cambia por otro."""
    from arx.modules import selfprotect
    return selfprotect._cg_opendir(cgroup_dir)


def _query(cg_fd: int, kind: int, room: int = 64) -> list[int]:
    """Los ids de los programas enganchados a ese cgroup en ese sentido."""
    import ctypes
    ids = (ctypes.c_uint32 * room)()
    attr = b._attr([(0, "I", cg_fd), (4, "I", kind), (16, "Q", ctypes.addressof(ids)), (24, "I", room)])
    b._sys(BPF_PROG_QUERY, attr)
    return list(ids)[:min(room, struct.unpack_from("<I", attr, 24)[0])]


def _prog_name(prog_id: int) -> bytes:
    fd = b._sys(b.BPF_PROG_GET_FD_BY_ID, b._attr([(0, "I", prog_id)]))
    try:
        return b.obj_info(fd, b.PROG_INFO_SIZE)[64:80].split(b"\0", 1)[0]
    finally:
        os.close(fd)


class Grants:
    """El mapa de cookies y los dos programas enganchados al cgroup. Construirlo puede lanzar BpfError u OSError."""

    def __init__(self, cgroup_dir: str, mark: int):
        self.dir = cgroup_dir
        self.fds: list[int] = []
        self.links: list[int] = []
        self.progs: list[int] = []
        try:
            self.grants_fd = self._keep(b.map_create(8, 4, max(GRANTS_MAX, LRU_PER_CPU * _cpus()), b"arx_own_grants",
                                                     BPF_MAP_TYPE_LRU_HASH))
            self.dropped_fd = self._keep(b.map_create(8, 8, DROPPED_MAX, b"arx_own_dropped", BPF_MAP_TYPE_LRU_HASH))
            cg = _open_cgroup(cgroup_dir)
            try:
                for kind, name in NAMES.items():
                    fd = self._keep(b.prog_load(program(mark, self.grants_fd, self.dropped_fd, kind == BPF_CGROUP_INET_INGRESS),
                                                0, name, 0,
                                                BPF_PROG_TYPE_CGROUP_SKB, kind)[0])
                    self.progs.append(fd)
                    self.links.append(self._keep(_link(fd, cg, kind)))
            finally:
                os.close(cg)
        except BaseException:
            self.close()
            raise

    def _keep(self, fd: int) -> int:
        self.fds.append(fd)
        return fd

    def grant(self, cookie: bytes) -> None:
        b.map_update(self.grants_fd, cookie, struct.pack("<I", 1))

    def dropped(self) -> dict[bytes, int]:
        return {k: struct.unpack("<Q", v)[0] for k, v in b.map_items(self.dropped_fd, 8, 8, limit=DROPPED_MAX).items()}

    def link_ids(self) -> list[int]:
        return [struct.unpack_from("<I", b.obj_info(fd, 32), 4)[0] for fd in self.links]

    def earlier(self) -> list[int]:
        """Los ids de los programas de un ownmark anterior que siguen enganchados aquí (o de quien no se puede saber)."""
        mine = {struct.unpack_from("<I", b.obj_info(fd, 88), 4)[0] for fd in self.progs}
        out = []
        cg = _open_cgroup(self.dir)
        try:
            for kind, name in NAMES.items():
                for pid in _query(cg, kind):
                    if pid in mine:
                        continue
                    try:
                        if _prog_name(pid) == name:
                            out.append(pid)
                    except OSError as e:
                        if e.errno != errno.ENOENT:        # ya no está; con otro error, puede ser uno anterior
                            out.append(pid)
        finally:
            os.close(cg)
        return out

    def close(self) -> None:
        b.close_fds(self.fds, links=self.links)
        self.fds, self.links, self.progs = [], [], []


class LinkHold:
    """En el gate: los enlaces de ownmark del guardián, con sus programas y sus mapas, abiertos también aquí. Siguen puestos
    si el guardián termina, hasta que el siguiente entregue los suyos o el cgroup desaparezca."""

    def __init__(self) -> None:
        self.held: dict[int, list[int]] = {}          # id del enlace → [enlace, programa, mapas…]
        self._lock = threading.Lock()

    def fds(self) -> list[int]:
        with self._lock:
            return [fd for fds in list(self.held.values()) for fd in fds]

    def take(self, ids, cgroup_dir: str, theirs) -> bool:
        """Los enlaces `ids` (los del guardián: `theirs`, los que tiene abiertos) en lugar de los de antes. Primero se
        sujetan los nuevos y después se sueltan los otros. True si se sujetan todos."""
        from arx.modules import selfprotect
        want = [int(i) for i in list(ids)[:4] if isinstance(i, int) and i > 0]
        try:
            inode = selfprotect._cg_stat(cgroup_dir).st_ino
        except OSError:
            return False
        got: dict[int, list[int]] = {}
        with self._lock:
            for i in want:
                fds = self.held.get(i) or (_open_link(i, inode) if i in theirs else None)
                if fds:
                    got[i] = fds
            if want and len(got) == len(want):
                old = [fds for i, fds in self.held.items() if i not in got]
                self.held = got
            else:
                old = [fds for i, fds in got.items() if i not in self.held]
        for fds in old:
            b.close_fds(fds, links=fds[:1])
        return bool(want) and len(got) == len(want)

    def tidy(self) -> None:
        """Suelta los que el núcleo ya desenganchó (su cgroup se quitó)."""
        with self._lock:
            gone = [i for i, fds in self.held.items() if _link_cgroup(fds[0]) == 0]
            old = [self.held.pop(i) for i in gone]
        for fds in old:
            b.close_fds(fds, links=fds[:1])

    def close(self) -> None:
        with self._lock:
            old, self.held = list(self.held.values()), {}
        for fds in old:
            b.close_fds(fds, links=fds[:1])


def _link_cgroup(fd: int) -> int | None:
    """El cgroup de un enlace (su inodo; 0: desenganchado). None si no es de cgroup o no se puede leer."""
    try:
        raw = b.obj_info(fd, 32)
    except OSError:
        return None
    return struct.unpack_from("<Q", raw, 16)[0] if struct.unpack_from("<I", raw, 0)[0] == BPF_LINK_TYPE_CGROUP else None


def _open_link(link_id: int, inode: int) -> list[int] | None:
    """El enlace, su programa y los mapas de este, abiertos, si es uno de ownmark en ese cgroup."""
    fds: list[int] = []
    try:
        fds.append(b._sys(BPF_LINK_GET_FD_BY_ID, b._attr([(0, "I", link_id)])))
        if _link_cgroup(fds[0]) != inode:
            raise OSError(errno.EINVAL, "not a link of that cgroup")
        fds.append(b._sys(b.BPF_PROG_GET_FD_BY_ID, b._attr([(0, "I", struct.unpack_from("<I", b.obj_info(fds[0], 32), 8)[0])])))
        info = b.obj_info(fds[1], b.PROG_INFO_SIZE)
        if info[64:80].split(b"\0", 1)[0] not in NAMES.values():
            raise OSError(errno.EINVAL, "not an ownmark program")
        for mid in b.prog_map_ids(fds[1])[:4]:
            fds.append(b._sys(b.BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid)])))
        return fds
    except OSError as e:
        vitals.swallowed("ownmark._open_link", e)
        b.close_fds(fds, links=fds[:1])
        return None


def start(cgroup: str | None, mark: int) -> bool:
    """En el guardián, antes de marcar el primer socket, y en cada barrido hasta que quede. `cgroup`: el de su servicio
    (selfnet.own_cgroup). True si está enganchado."""
    with _lock:
        _state["ran"] = True
        if _state["live"] is not None:
            return True
        if not cgroup:
            _state["why"] = NO_CGROUP
            return False
        try:
            _state["live"] = Grants(os.path.join(CGROUP_FS, cgroup), mark)
            _state.update(why=None, seen={}, earlier=[])
        except (OSError, ValueError) as e:
            _state["why"] = f"{type(e).__name__}: {str(e)[:200]}"
            vitals.swallowed("ownmark.start", e)
            return False
    return True


def settle(hand=None) -> bool:
    """Entrega los enlaces al gate (`hand(ids, status())`), que suelta los de un guardián anterior, y mira si queda alguno
    de esos enganchado: con él, los sockets de este se quedarían sin salida, así que aún no se marca. True: se puede
    marcar."""
    live = _state["live"]
    ids: list[int] = []
    said = status()
    try:
        if live is not None:
            ids = live.link_ids()
        if hand is not None:
            hand(ids, said)
        if live is not None:
            _state["earlier"] = live.earlier()
    except (OSError, ValueError) as e:
        vitals.swallowed("ownmark.settle", e)
        _state["earlier"] = _state["earlier"] or [0]       # no se sabe: como si quedara
    if hand is not None and status() != said:
        hand(ids, status())
    return active()


def attached() -> bool:
    """¿Tiene este proceso los suyos enganchados (aunque quede alguno anterior)?"""
    return _state["live"] is not None


def active() -> bool:
    """¿Vale la marca? El programa, enganchado y solo."""
    return _state["live"] is not None and not _state["earlier"]


def ran() -> bool:
    """¿Es este proceso el que lleva la marca de Arx (el guardián)?"""
    return bool(_state["ran"])


def stop() -> None:
    with _lock:
        live, _state["live"] = _state["live"], None
    if live is not None:
        live.close()


def cookie_of(sock) -> bytes:
    """La cookie del socket, como la da el núcleo."""
    return sock.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8)


def grant(sock) -> bool:
    """¿Se puede marcar este socket? Solo con el programa enganchado y su cookie apuntada; nunca uno MPTCP."""
    live = _state["live"]
    if live is None or not active():
        return False
    try:
        if sock.getsockopt(socket.SOL_SOCKET, SO_PROTOCOL) == IPPROTO_MPTCP:
            return False
        live.grant(cookie_of(sock))
        return True
    except (OSError, ValueError) as e:
        vitals.swallowed("ownmark.grant", e)
        return False


def new_drops() -> int:
    """Los paquetes descartados desde la última vez que se preguntó."""
    live = _state["live"]
    if live is None:
        return 0
    try:
        got = live.dropped()
    except OSError as e:
        vitals.swallowed("ownmark.new_drops", e)
        return 0
    seen = _state["seen"]
    n = sum(max(0, v - seen.get(k, 0)) for k, v in got.items())
    _state["seen"] = got
    return n


def status() -> dict:
    """Lo que ve el guardián: ¿pasan sus sockets por delante de los bloqueos?, y si no, por qué."""
    why = _state["why"] or ("an earlier one is still attached" if _state["earlier"] else
                            "nftables does not take its rule" if _state["rule"] is False else None)
    return {"active": active() and _state["rule"] is not False, "why": why}


def note_rule(ok: bool | None) -> None:
    """¿Aceptó nftables la regla que exime a los sockets marcados?"""
    _state["rule"] = ok


def _is_a_service(path: str = "/proc/self/cgroup") -> bool:
    """¿Corre como servicio de systemd (también con cgroup v1 o híbrido), y no a mano en una sesión?"""
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            return any(line.rstrip("\n").endswith(".service") for line in f)
    except OSError:
        return False


def findings() -> list[dict]:
    """En cada barrido del guardián: si la marca no vale, se dice, una vez por cada porqué."""
    from arx.i18n import tr
    why = status()["why"] or "?"
    if not ran() or status()["active"]:
        _state["told"] = None
        return []
    if _state["told"] == why or (why == NO_CGROUP and not _is_a_service()):
        return []
    _state["told"] = why
    return [{"sev": "med", "kind": "kernel_shield_degraded",
             "detail": tr("Arx's own connections do not have their exemption from its blocks: the kernel program that "
                          "vouches for them is not in place ({why})", why=why),
             "why": tr("Arx tries again on each sweep, and meanwhile it still does not block the addresses it uses. See: "
                       "arx doctor"),
             "fp_key": "kernel_shield_degraded|ownmark"}]
