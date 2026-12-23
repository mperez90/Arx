"""Arx · ownmark — la marca de red de Arx vale solo en los sockets que abrió el guardián (0.1.2, arxid).

Las cadenas de Arx aceptan primero lo de los sockets de su servicio que llevan su marca (selfnet): así ningún bloqueo toca
sus canales. Qué socket es de Arx no lo dice la marca, que es un número: lo dice el guardián. Antes de marcar uno, apunta
su cookie (el número único que el núcleo da a cada socket y no repite) en un mapa que solo tiene él, y un programa
cgroup_skb enganchado a su cgroup descarta, en los dos sentidos, lo que lleve la marca en un socket sin apuntar, la
escribiera quien la escribiera (setsockopt, io_uring, un programa BPF, un socket aceptado de otro marcado).

  · No depende del gate ni de sus reinicios: el programa, el mapa y los sockets son del mismo proceso, nacen y mueren con
    él. El guardián nuevo engancha el suyo antes de poner la exención en las cadenas y antes de abrir el primero.
  · Solo ve lo de su propio cgroup, y solo descarta lo marcado sin apuntar: lo demás sale como siempre.
  · Si no se puede enganchar, los canales de Arx siguen igual, y flowwatch avisa de cualquier socket marcado que no abrió
    él.
  · Un socket que no se puede apuntar no se marca: sale sin exención, nunca descartado.
"""
from __future__ import annotations

import os
import socket
import struct
import threading

from arx.modules import bpflsm as b
from arx.modules import vitals

BPF_PROG_TYPE_CGROUP_SKB = 8
BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_EGRESS = 0, 1
BPF_LINK_CREATE = 28
BPF_MAP_TYPE_LRU_HASH = 9
HELPER_SOCKET_COOKIE, HELPER_SK_FULLSOCK = 46, 95
SKB_SK = 168               # struct __sk_buff: sk
SOCK_MARK = 16             # struct bpf_sock: mark
SO_COOKIE = 57
GRANTS_MAX = 8192          # LRU: un socket en uso se consulta en cada paquete y nunca es el que sale
DROPPED_MAX = 1024
CGROUP_FS = "/sys/fs/cgroup"

_lock = threading.Lock()
_state: dict = {"live": None, "why": None, "seen": {}}


def program(mark: int, grants_fd: int, dropped_fd: int) -> bytes:
    """r6 = skb. 1 deja pasar, 0 descarta."""
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(1, 6, SKB_SK), ("jeq_imm", 1, 0, "pass"),
        b.call(HELPER_SK_FULLSOCK), ("jeq_imm", 0, 0, "pass"),
        b.ldx_w(2, 0, SOCK_MARK), ("jne_imm", 2, mark, "pass"),
        b.mov_reg(1, 6), b.call(HELPER_SOCKET_COOKIE), b.stx_dw(10, 0, -8),
        b.ld_map_fd(1, grants_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "pass"),
        b.ld_map_fd(1, dropped_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "first"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), ("ja", "drop"),
        "first", b.st_dw(10, -16, 1),
        b.ld_map_fd(1, dropped_fd), b.mov_reg(2, 10), b.add_imm(2, -8), b.mov_reg(3, 10), b.add_imm(3, -16),
        b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "drop", b.mov_imm(0, 0), b.exit_(),
        "pass", b.mov_imm(0, 1), b.exit_()])


def _link(prog_fd: int, cg_fd: int, kind: int) -> int:
    return b._sys(BPF_LINK_CREATE, b._attr([(0, "I", prog_fd), (4, "I", cg_fd), (8, "I", kind), (12, "I", 0)]))


class Grants:
    """El mapa de cookies y los dos programas enganchados al cgroup. Construirlo puede lanzar BpfError u OSError."""

    def __init__(self, cgroup_dir: str, mark: int):
        self.fds: list[int] = []
        self.links: list[int] = []
        try:
            self.grants_fd = self._keep(b.map_create(8, 4, GRANTS_MAX, b"arx_own_grants", BPF_MAP_TYPE_LRU_HASH))
            self.dropped_fd = self._keep(b.map_create(8, 8, DROPPED_MAX, b"arx_own_dropped", BPF_MAP_TYPE_LRU_HASH))
            cg = os.open(cgroup_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
            try:
                for kind, name in ((BPF_CGROUP_INET_EGRESS, b"arx_own_out"), (BPF_CGROUP_INET_INGRESS, b"arx_own_in")):
                    fd = self._keep(b.prog_load(program(mark, self.grants_fd, self.dropped_fd), 0, name, 0,
                                                BPF_PROG_TYPE_CGROUP_SKB, kind)[0])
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

    def close(self) -> None:
        b.close_fds(self.fds, links=self.links)
        self.fds, self.links = [], []


def start(cgroup: str | None, mark: int) -> bool:
    """En el guardián, antes de marcar el primer socket. `cgroup`: el de su servicio (selfnet.own_cgroup)."""
    with _lock:
        if _state["live"] is not None:
            return True
        if not cgroup:
            _state["why"] = "no cgroup of its own"
            return False
        try:
            _state["live"] = Grants(os.path.join(CGROUP_FS, cgroup), mark)
            _state.update(why=None, seen={})
            return True
        except (OSError, ValueError) as e:
            _state["why"] = f"{type(e).__name__}: {str(e)[:200]}"
            vitals.swallowed("ownmark.start", e)
            return False


def stop() -> None:
    with _lock:
        live, _state["live"] = _state["live"], None
    if live is not None:
        live.close()


def grant(sock) -> bool:
    """¿Se puede marcar este socket? Con el programa enganchado, solo si su cookie queda apuntada; sin él, siempre."""
    live = _state["live"]
    if live is None:
        return True
    try:
        live.grant(sock.getsockopt(socket.SOL_SOCKET, SO_COOKIE, 8))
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
    return {"active": _state["live"] is not None, "why": _state["why"]}
