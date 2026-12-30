"""0.1.3 · dnsasked: quién pidió cada nombre, cuando quien lo pregunta fuera es otro (en arx-gate).

El vigía de DNS (dnstunnel) ve cada consulta con la cuenta del socket que la envía. Con un resolutor en medio esa cuenta es
la del resolutor. Quien pregunta por el puerto 53 de la propia máquina ya se ve con la suya; faltaban dos caminos:

  · los clientes por socket unix: nss-resolve habla con systemd-resolved por varlink, resolvectl y otros por D-Bus, y glibc
    con nscd o sssd por los suyos. Un programa LSM en `socket_sendmsg` mira a qué socket va cada envío y, si es uno de esos
    (PATHS), deja en un ringbuf el mensaje con la cuenta, el proceso y el cgroup;
  · los contenedores cuyo tráfico no pasa por un puente del host (macvlan, ipvlan, podman sin root) o que preguntan al DNS
    de dentro de Docker (127.0.0.11): un programa cgroup_skb enganchado solo a los cgroups de esos contenedores deja en el
    mismo ringbuf cada paquete de DNS con su cgroup.

Ninguno niega nada. Donde el núcleo no tiene el LSM bpf, el primero va en la entrada de la misma función (fentry). Un hilo del gate vacía el ringbuf y guarda lo último; el guardián lo pide por el socket del gate.

Coste: en un envío que no va por un socket unix, tres comparaciones; en uno unix, leer la ruta del otro extremo. Lo que
llega se vacía como mucho cada GATHER_S (el ringbuf pone el tope), y cada cuenta o cgroup deja RATE_PER_S por segundo; lo
que pasa de ahí se cuenta en `lost`.
"""
from __future__ import annotations

import base64
import collections
import os
import re
import struct
import threading

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import bpfring

HOOK, FENTRY = "bpf_lsm_socket_sendmsg", "security_socket_sendmsg"
KIND_ASKED, KIND_BOXED = 0x21, 0x22       # el primer u32 de cada registro
VARLINK, DBUS, NSCD, SSSD = 1, 2, 3, 4
PATHS = {"/run/systemd/resolve/io.systemd.Resolve": VARLINK,
         "/run/dbus/system_bus_socket": DBUS, "/var/run/dbus/system_bus_socket": DBUS,
         "/run/nscd/socket": NSCD, "/var/run/nscd/socket": NSCD, "/var/db/nscd/socket": NSCD,
         "/var/lib/sss/pipes/nss": SSSD}
PATH_MAX = 64
HEAD, SEGS, SEG = 56, 4, 512              # kind, por dónde, hora, pid, cuenta, cgroup, cuatro longitudes, relleno
RECORD = HEAD + SEGS * SEG
PACKET = 512                              # como COPY_RANGE de netcover
SCAN = (16, 256)                          # dónde se busca «resolve1» en un mensaje de D-Bus
RATE_PER_S = 400
RING = 64 * 4096
GATHER_S = 0.25
KEPT = 4096
REPLY_EVENTS, REPLY_BYTES = 400, 48 * 1024
BOXES_MAX = 64
DOCKER_DNS = 0x0B00007F                   # 127.0.0.11, tal y como está en memoria
PROG_TYPE_CGROUP_SKB, INGRESS, EGRESS = 8, 0, 1
HELPER_SKB_LOAD, HELPER_SKB_CGROUP = 26, 79
HELPER_READ_USER, HELPER_READ_KERNEL = 112, 113
LRU_HASH, PERCPU_ARRAY = 9, 6
GETHOSTBYNAME, GETHOSTBYNAME6, GETAI = 4, 5, 14
_WORD = re.compile(r"[^\x00-\x20\"'\\,:;{}\[\]()<>/@=\x7f]{1,253}")


def settings(cfg: dict | None) -> dict:
    v = str(((cfg or {}).get("network") or {}).get("dns_asked", "on")).lower()
    return {"enabled": v not in ("off", "false", "0", "no")}


# ── BTF ──────────────────────────────────────────────────────────────────────
def enum_values(btf: b.BTF, name: str) -> dict[str, int]:
    for noff, kind, vlen, _s, at, _f in btf.types:
        if kind == 6 and noff and btf.name(noff) == name:
            return {btf.name(n): v for n, v in (struct.unpack_from("<Ii", btf.data, at + 8 * i) for i in range(vlen))}
    return {}


def offsets(btf: b.BTF, hook: str = HOOK) -> dict | None:
    from arx.modules import kbrake
    params = kbrake.func_params(btf, hook) or []
    kinds = enum_values(btf, "iter_type")
    out = {"hook": btf.find(btf.KIND_FUNC, hook), "type": btf.member("socket", "type"), "sock_sk": btf.member("socket", "sk"),
           "family": btf.member("sock_common", "skc_family"), "peer": btf.member("unix_sock", "peer"),
           "addr": btf.member("unix_sock", "addr"), "name": btf.member("unix_address", "name"),
           "iter": btf.member("msghdr", "msg_iter"), "count": btf.member("iov_iter", "count"),
           "segs": btf.member("iov_iter", "nr_segs"), "iovec": kinds.get("ITER_IOVEC")}
    vec = btf.member("iov_iter", "__iov")
    out["iov"] = vec if vec is not None else btf.member("iov_iter", "iov")
    if None in out.values() or "sock" not in params or "msg" not in params:
        return None
    out.update(sock=params.index("sock"), msg=params.index("msg"), ubuf=btf.member("iov_iter", "ubuf"),
               ubuf_kind=kinds.get("ITER_UBUF"), kind=btf.member("iov_iter", "iter_type"), kind_u32=False)
    if out["kind"] is None:                        # antes de Linux 5.14: `type`, con el sentido en el bit 0
        out.update(kind=btf.member("iov_iter", "type"), kind_u32=True)
    return out if out["kind"] is not None else None


# ── los programas ────────────────────────────────────────────────────────────
def ldx_b(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x71, dst, src, off)


def ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def stx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x6B, dst, src, off)


def _read(helper: int, to: int, size: int, reg: int, off: int) -> list:
    """[r10+to, +size) = lo que hay en reg+off; si no se puede leer, fuera."""
    return [b.mov_reg(3, reg), b.add_imm(3, off), b.mov_reg(1, 10), b.add_imm(1, to), b.mov_imm(2, size),
            b.call(helper), ("jne_imm", 0, 0, "out")]


def _lost(m: dict) -> list:
    return ["lost", b.st_w(10, -8, 0), b.ld_map_fd(1, m["lost"]), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0)]


def _rate(m: dict) -> list:
    """La clave está en [r10-16]: como mucho RATE_PER_S por segundo de cada una. Deja la hora en [r10-24]."""
    return [b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -24),
            b.ld_map_fd(1, m["rate"]), b.mov_reg(2, 10), b.add_imm(2, -16), b.call(b.HELPER_MAP_LOOKUP),
            ("jne_imm", 0, 0, "known"),
            b.ldx_dw(1, 10, -24), b.stx_dw(10, 1, -40), b.st_dw(10, -32, 1),
            b.ld_map_fd(1, m["rate"]), b.mov_reg(2, 10), b.add_imm(2, -16), b.mov_reg(3, 10), b.add_imm(3, -40),
            b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE), ("ja", "within"),
            "known",
            b.ldx_dw(1, 10, -24), b.ldx_dw(2, 0, 0), b.sub_reg(1, 2), ("jgt_imm", 1, 1_000_000_000, "renew"),
            b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 8),
            b.ldx_dw(1, 0, 8), ("jgt_imm", 1, RATE_PER_S, "lost"), ("ja", "within"),
            "renew", b.ldx_dw(1, 10, -24), b.stx_dw(0, 1, 0), b.mov_imm(1, 1), b.stx_dw(0, 1, 8),
            "within"]


def _scratch(m: dict) -> list:
    """r8 = el registro en preparación de este procesador."""
    return [b.st_w(10, -8, 0), b.ld_map_fd(1, m["scratch"]), b.mov_reg(2, 10), b.add_imm(2, -8),
            b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.mov_reg(8, 0)]


def _out(m: dict) -> list:
    """El registro de r8, de r3 bytes, al ringbuf."""
    return [b.ld_map_fd(1, m["ring"]), b.mov_reg(2, 8), b.mov_imm(4, 0), b.call(bpfring.HELPER_RINGBUF_OUTPUT),
            ("jne_imm", 0, 0, "lost"), ("ja", "out")]


def _segment(i: int, base: int, size: int, tag: str) -> list:
    """El trozo i del mensaje: [r10+base] = dónde está en el proceso, [r10+size] = cuánto ocupa."""
    return [b.ldx_dw(2, 10, size), ("jeq_imm", 2, 0, f"{tag}_end{i}"),
            ("jgt_imm", 2, SEG, f"{tag}_cut{i}"), ("ja", f"{tag}_fits{i}"), f"{tag}_cut{i}", b.mov_imm(2, SEG), f"{tag}_fits{i}",
            b.stx_dw(10, 2, -8), b.mov_reg(1, 8), b.add_imm(1, HEAD + i * SEG), b.ldx_dw(3, 10, base),
            b.call(HELPER_READ_USER), ("jne_imm", 0, 0, f"{tag}_end{i}"),
            b.ldx_dw(2, 10, -8), stx_h(8, 2, 40 + 2 * i), f"{tag}_end{i}"]


def asked_program(off: dict, m: dict) -> bytes:
    """r6 = msg, r7 = socket, sock o cuenta, r8 = el registro, r9 = por dónde. Siempre devuelve 0 (no niega)."""
    find = []
    for at in range(*SCAN):
        find += [b.ldx_dw(1, 8, HEAD + at), ("jeq_reg", 1, 2, "ours")]
    ubuf = []
    if off["ubuf"] is not None and off["ubuf_kind"] is not None:
        ubuf = [("jne_imm", 7, off["ubuf_kind"], "vec"),
                *_read(HELPER_READ_KERNEL, -48, 8, 6, off["iter"] + off["ubuf"]),
                *_read(HELPER_READ_KERNEL, -40, 8, 6, off["iter"] + off["count"]),
                *_segment(0, -48, -40, "one"), ("ja", "read"), "vec"]
    vec = []
    for i in range(SEGS):
        vec += [b.ldx_dw(1, 10, -56), ("jeq_imm", 1, i, "read"),
                b.ldx_dw(3, 10, -64), b.add_imm(3, 16 * i), b.mov_reg(1, 10), b.add_imm(1, -48), b.mov_imm(2, 16),
                b.call(HELPER_READ_KERNEL), ("jne_imm", 0, 0, "read"), *_segment(i, -48, -40, "vec")]
    kind = [*_read(HELPER_READ_KERNEL, -8, 4 if off["kind_u32"] else 1, 6, off["iter"] + off["kind"]),
            b.ldx_w(7, 10, -8) if off["kind_u32"] else ldx_b(7, 10, -8),
            *([b.and_imm(7, -2)] if off["kind_u32"] else [])]
    return b.assemble([
        b.ldx_dw(6, 1, 8 * off["msg"]), b.ldx_dw(7, 1, 8 * off["sock"]),
        ("jeq_imm", 7, 0, "out"), ("jeq_imm", 6, 0, "out"),
        ldx_h(2, 7, off["type"]), b.ldx_dw(7, 7, off["sock_sk"]), ("jeq_imm", 7, 0, "out"),
        ldx_h(1, 7, off["family"]), ("jne_imm", 1, 1, "out"), ("jne_imm", 2, 1, "out"),        # unix, de flujo
        *_read(HELPER_READ_KERNEL, -8, 8, 7, off["peer"]), b.ldx_dw(7, 10, -8), ("jeq_imm", 7, 0, "out"),
        *_read(HELPER_READ_KERNEL, -8, 8, 7, off["addr"]), b.ldx_dw(7, 10, -8), ("jeq_imm", 7, 0, "out"),
        *[b.st_dw(10, at, 0) for at in range(-PATH_MAX, 0, 8)],
        b.mov_reg(1, 10), b.add_imm(1, -PATH_MAX), b.mov_imm(2, PATH_MAX), b.mov_reg(3, 7),
        b.add_imm(3, off["name"] + 2), b.call(b.HELPER_PROBE_READ_KERNEL_STR),
        b.ld_map_fd(1, m["paths"]), b.mov_reg(2, 10), b.add_imm(2, -PATH_MAX), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"), b.ldx_w(9, 0, 0),
        *_scratch(m),
        b.mov_imm(1, KIND_ASKED), b.stx_w(8, 1, 0), b.stx_w(8, 9, 4), b.mov_imm(1, 0), b.stx_dw(8, 1, 40),
        *kind, *ubuf,
        ("jne_imm", 7, off["iovec"], "out"),
        *_read(HELPER_READ_KERNEL, -64, 8, 6, off["iter"] + off["iov"]),
        *_read(HELPER_READ_KERNEL, -56, 8, 6, off["iter"] + off["segs"]),
        *vec,
        "read", ("jne_imm", 9, DBUS, "ours"),
        b.ld_imm64(2, struct.unpack("<Q", b"resolve1")[0]), *find, ("ja", "out"),
        "ours",
        b.call(b.HELPER_UID_GID), b.stx_dw(8, 0, 24), b.mov_reg(1, 0), b.lsh_imm(1, 32), b.rsh_imm(1, 32),
        b.mov_imm(2, 1), b.lsh_imm(2, 40), b.or_reg(1, 2), b.stx_dw(10, 1, -16),        # la cuenta, aparte de los cgroups
        *_rate(m), b.ldx_dw(1, 10, -24), b.stx_dw(8, 1, 8),
        b.call(b.HELPER_PID_TGID), b.stx_dw(8, 0, 16), b.call(b.HELPER_CGROUP_ID), b.stx_dw(8, 0, 32),
        b.mov_imm(3, RECORD), *_out(m), *_lost(m),
        "out", b.mov_imm(0, 0), b.exit_()])


def boxed_program(m: dict) -> bytes:
    """Cada paquete de DNS que entra o sale por un socket de ese cgroup, entero desde su cabecera IP. Devuelve 1 (pasa)."""
    def load(at: int, size: int) -> list:
        return [b.mov_reg(1, 6), b.mov_reg(3, 10), b.add_imm(3, at), b.mov_imm(4, size), b.call(HELPER_SKB_LOAD),
                ("jne_imm", 0, 0, "out")]
    port = struct.unpack("<H", struct.pack(">H", 53))[0]
    return b.assemble([
        b.mov_reg(6, 1), b.mov_imm(2, 0), *load(-64, 40),
        ldx_b(1, 10, -64), b.mov_reg(7, 1), b.rsh_imm(1, 4),
        ("jeq_imm", 1, 4, "v4"), ("jne_imm", 1, 6, "out"),
        b.mov_imm(7, 40), ldx_b(8, 10, -58), b.mov_imm(9, 0), ("ja", "proto"),
        "v4", b.and_imm(7, 15), b.lsh_imm(7, 2), ldx_b(8, 10, -55), ldx_h(1, 10, -58), b.and_imm(1, 0xFF1F),
        ("jne_imm", 1, 0, "out"),                                          # un trozo que no es el primero
        b.mov_imm(9, 1), b.ldx_w(1, 10, -48), ("jeq_imm", 1, DOCKER_DNS, "proto"),
        b.ldx_w(1, 10, -52), ("jeq_imm", 1, DOCKER_DNS, "proto"), b.mov_imm(9, 0),
        "proto", ("jeq_imm", 8, 17, "ports"), ("jne_imm", 8, 6, "out"),
        "ports", b.mov_reg(2, 7), *load(-24, 4),
        ("jne_imm", 9, 0, "dns"), ldx_h(1, 10, -24), ("jeq_imm", 1, port, "dns"),
        ldx_h(1, 10, -22), ("jne_imm", 1, port, "out"),
        "dns", ("jne_imm", 8, 6, "whole"),
        b.mov_reg(2, 7), b.add_imm(2, 13), *load(-24, 1), ldx_b(1, 10, -24), b.and_imm(1, 8), ("jeq_imm", 1, 0, "out"),
        "whole", b.mov_reg(1, 6), b.call(HELPER_SKB_CGROUP), b.stx_dw(10, 0, -16),
        *_rate(m), *_scratch(m),
        b.mov_imm(1, KIND_BOXED), b.stx_dw(8, 1, 0), b.ldx_dw(1, 10, -24), b.stx_dw(8, 1, 8),
        b.ldx_dw(1, 10, -16), b.stx_dw(8, 1, 32),
        b.ldx_w(9, 6, 0), ("jgt_imm", 9, PACKET, "long"), ("ja", "sized"), "long", b.mov_imm(9, PACKET), "sized",
        b.add_imm(9, -1), b.and_imm(9, PACKET - 1), b.add_imm(9, 1), stx_h(8, 9, 40),
        b.mov_reg(1, 6), b.mov_imm(2, 0), b.mov_reg(3, 8), b.add_imm(3, HEAD), b.mov_reg(4, 9), b.call(HELPER_SKB_LOAD),
        ("jne_imm", 0, 0, "out"),
        b.mov_reg(3, 9), b.add_imm(3, HEAD), *_out(m), *_lost(m),
        "out", b.mov_imm(0, 1), b.exit_()])


# ── lo que se lee ────────────────────────────────────────────────────────────
def words(data: bytes) -> list[str]:
    """Los textos de un mensaje que pueden ser un nombre, en minúsculas, sin punto final y con los acentos en punycode."""
    out: list[str] = []
    for w in _WORD.findall(data.decode("utf-8", "replace")):
        w = w.rstrip(".").lower()
        if not w.isascii():
            try:
                w = w.encode("idna").decode("ascii")
            except UnicodeError:
                continue
        if w and not w.isdigit() and w not in out:
            out.append(w)
    return out


def names(via: int, parts: list[bytes]) -> list[str]:
    """Los nombres que pide un mensaje: en varlink y D-Bus, los de su cuerpo; en nscd y sssd, su clave."""
    data = b"".join(parts)
    if via == NSCD:
        if len(data) < 13:
            return []
        _version, kind, size = struct.unpack_from("<iii", data)
        return words(data[12:12 + max(0, min(size, 254))])[:1] if kind in (GETHOSTBYNAME, GETHOSTBYNAME6, GETAI) else []
    if via == SSSD:
        return [w for w in words(data[16:]) if "." in w][:2]
    if via == VARLINK:
        m = re.search(rb'"name"\s*:\s*"((?:[^"\\]|\\.){1,1100})"', data)
        if m is None or b"io.systemd.Resolve.Resolve" not in data:
            return []
        import json
        try:
            return words(str(json.loads(b'"' + m.group(1) + b'"')).encode("utf-8", "replace"))[:1]
        except ValueError:
            return []
    if len(data) < 16 or data[1:2] != b"\x01" or b"Resolve" not in data:      # solo una llamada
        return []
    size = struct.unpack_from("<I" if data[:1] == b"l" else ">I", data, 4)[0]
    fields = struct.unpack_from("<I" if data[:1] == b"l" else ">I", data, 12)[0]
    body = (16 + fields + 7) & ~7
    return words(data[body:body + min(size, 1024)])[:4] if body < len(data) else []


def decode(raw: bytes) -> dict | None:
    if len(raw) < HEAD:
        return None
    kind, via, at, pid, ugid, cgroup = struct.unpack_from("<IIQQQQ", raw)
    if kind == KIND_BOXED:
        size = struct.unpack_from("<H", raw, 40)[0]
        packet = bytearray(raw[HEAD:HEAD + size])
        if len(packet) < 28:
            return None
        ihl = (packet[0] & 15) * 4
        if packet[0] >> 4 == 4 and packet[16:20] == b"\x7f\0\0\x0b" and len(packet) >= ihl + 4:
            packet[ihl + 2:ihl + 4] = b"\0\x35"        # Docker cambia el puerto por el de su DNS antes de que salga
        return {"at": at, "cgroup": cgroup, "packet": bytes(packet)}
    if kind != KIND_ASKED or len(raw) < RECORD:
        return None
    sizes = struct.unpack_from("<4H", raw, 40)
    got = names(via, [raw[HEAD + i * SEG:HEAD + i * SEG + min(n, SEG)] for i, n in enumerate(sizes) if n])
    return {"at": at, "cgroup": cgroup, "uid": ugid & 0xFFFFFFFF, "pid": pid >> 32, "via": via, "names": got} if got else None


# ── en el gate ───────────────────────────────────────────────────────────────
class _Gather(bpfring.Dispatcher):
    """Como Dispatcher, pero junta lo de GATHER_S antes de leer: con mucho tráfico no despierta por cada registro."""

    def dispatch(self) -> None:
        self.stop_ev.wait(GATHER_S)
        super().dispatch()


class Asked:
    """El ringbuf, los programas y lo último que dejaron. Sin ninguno de los dos programas, BpfError."""

    def __init__(self, btf_path: str = b.BTF_PATH):
        self.fds: list[int] = []
        self.asked: int | None = None                 # el enlace del que apunta quién pregunta
        self.gone = 0                                 # los que se pidieron y ya no estaban
        self.links: dict[str, list[int]] = {}         # cgroup del contenedor → sus dos enlaces
        self.why: dict[str, str] = {}
        self.disp = self.ring = None
        self.lock = threading.Lock()
        self.kept: collections.deque = collections.deque(maxlen=KEPT)
        self.seq = self.passed = 0                    # el último guardado; los que salieron de `kept` sin que nadie los pidiera
        self.clients = False
        self.progs: dict[int, int] = {}
        try:
            self.ring = bpfring.Ring(RING, b"arx_dnsask")
            m = {"ring": self.ring.fd, "lost": self.ring.lost_fd,
                 "rate": self._keep(b.map_create(8, 16, 4096, b"arx_dnsrate", LRU_HASH)),
                 "scratch": self._keep(b.map_create(4, RECORD, 1, b"arx_dnsscr", PERCPU_ARRAY)),
                 "paths": self._keep(b.map_create(PATH_MAX, 4, 16, b"arx_dnspath"))}
            for path, via in PATHS.items():
                b.map_update(m["paths"], os.fsencode(path).ljust(PATH_MAX, b"\0"), struct.pack("<I", via))
            self._load_clients(m, btf_path)
            try:
                for kind, name in ((EGRESS, b"arx_dnsbox_out"), (INGRESS, b"arx_dnsbox_in")):
                    self.progs[kind] = self._keep(b.prog_load(boxed_program(m), 0, name, prog_type=PROG_TYPE_CGROUP_SKB,
                                                              attach_type=kind)[0])
            except (OSError, ValueError) as e:
                self.progs = {}
                self.why["boxes"] = f"{type(e).__name__}: {str(e)[:200]}"
            if not self.clients and not self.progs:
                raise b.BpfError(0, "; ".join(self.why.values()))
            self.disp = _Gather(self.ring)
            self.disp.on(KIND_ASKED, self._note)
            self.disp.on(KIND_BOXED, self._note)
            if not self.disp.start("arx-dnsasked"):
                raise OSError("no thread")
        except BaseException:
            self.close()
            raise

    def _keep(self, fd: int) -> int:
        self.fds.append(fd)
        return fd

    def _load_clients(self, m: dict, btf_path: str) -> None:
        try:
            btf = b.kernel_btf(btf_path)
        except (OSError, ValueError) as e:
            self.why["clients"] = f"{type(e).__name__}: {str(e)[:200]}"
            return
        for hook, extra in ((HOOK, {}), (FENTRY, {"prog_type": b.BPF_PROG_TYPE_TRACING,
                                                  "attach_type": b.BPF_TRACE_FENTRY})):
            if hook == HOOK and not b.available()[0]:
                continue
            off = offsets(btf, hook)
            if off is None:
                self.why["clients"] = tr("this kernel's BTF lacks what Arx reads from a message")
                continue
            try:
                fd = self._keep(b.prog_load(asked_program(off, m), off["hook"], b"arx_dnsasked", **extra)[0])
                self.asked = self._keep(b.attach(fd))
            except (OSError, ValueError) as e:
                self.why["clients"] = f"{type(e).__name__}: {str(e)[:200]}"
                continue
            self.clients = True
            self.why.pop("clients", None)
            return

    def _note(self, raw: bytes) -> None:
        got = decode(raw)
        if got is None:
            return
        with self.lock:
            self.seq += 1
            self.kept.append((self.seq, got))

    def watch(self, boxes) -> list[str]:
        """Engancha los cgroups de `boxes` (rutas de contenedor) y suelta los demás. Las que quedan enganchadas."""
        from arx.modules import containers, ownmark
        want = []
        for box in list(boxes or [])[:BOXES_MAX]:
            got = containers.identify(str(box)) if isinstance(box, str) and ".." not in box.split("/") else None
            if got and got["cgroup"] == box.strip("/"):
                want.append(got["cgroup"])
        with self.lock:
            old = [self.links.pop(x) for x in list(self.links) if x not in want]
        for links in old:
            _close(links)
        self.gone = 0
        if self.progs:
            self.why.pop("boxes", None)
        for box in want:
            if box in self.links or not self.progs:
                continue
            links: list[int] = []
            try:
                cg = ownmark._open_cgroup(os.path.join(b.CGROUP_ROOT, box))
                try:
                    for kind, fd in self.progs.items():
                        links.append(ownmark._link(fd, cg, kind))
                finally:
                    os.close(cg)
                with self.lock:
                    self.links[box] = links
            except (OSError, ValueError) as e:
                _close(links)
                if isinstance(e, FileNotFoundError):           # el contenedor ya se fue
                    self.gone += 1
                    continue
                self.why["boxes"] = f"{type(e).__name__}: {str(e)[:200]}"
        return sorted(list(self.links))

    def take(self, since: int) -> dict:
        """Lo que llegó después de `since`, hasta lo que cabe en una respuesta; `more`: queda más."""
        out, size, last = [], 0, since
        with self.lock:
            if self.ring is None:                              # se está cerrando
                return {"ok": False, "why": "closing"}
            before, since = since, since if since <= self.seq else 0
            last = since                                       # quien pregunta iba por delante: el gate volvió a empezar
            first = self.kept[0][0] if self.kept else self.seq + 1
            gone = max(0, first - 1 - since) if since or before else 0
            for seq, got in self.kept:
                if seq <= since:
                    continue
                if len(out) >= REPLY_EVENTS or size > REPLY_BYTES:
                    break
                ev = dict(got)
                if "packet" in ev:
                    ev["packet"] = base64.b64encode(ev["packet"]).decode("ascii")
                size += len(ev.get("packet") or "") + sum(map(len, ev.get("names") or [])) + 90
                out.append(ev)
                last = seq
            return {"ok": True, "events": out, "last": last if out else self.seq, "more": bool(out) and last < self.seq,
                    "lost": self.ring.lost() + gone + (before > since), **self.status()}

    def status(self) -> dict:
        return {"clients": self.clients, "boxes": len(self.links), "gone": self.gone, "can_box": bool(self.progs), "why": dict(self.why)}

    def own_fds(self) -> list[int]:
        r = self.ring
        ring = [r.fd, r.lost_fd] if r is not None else []
        return [fd for fd in [*ring, *list(self.fds), *(x for v in list(self.links.values()) for x in v)] if fd >= 0]

    def close(self) -> None:
        with self.lock:
            old, self.links = list(self.links.values()), {}
        if self.disp is not None:
            self.disp.stop()
            self.disp = None
        fds, self.fds, asked, self.asked = self.fds, [], self.asked, None
        b.close_fds(fds, links=[*(fd for links in old for fd in links), *([] if asked is None else [asked])])
        with self.lock:
            ring, self.ring = self.ring, None
        if ring is not None:
            ring.close()


def _close(fds: list[int]) -> None:
    for fd in reversed(fds):
        try:
            os.close(fd)
        except OSError:
            pass


def told(st: dict | None, why: str | None, over: int = 0) -> str:
    """La línea del estado: qué se apunta, y lo que queda sin mirar."""
    from arx.i18n import tr
    unseen = [tr("{n} DNS queries or answers over the limit were counted but not examined", n=over)] if over else []
    if not isinstance(st, dict):
        return "; ".join([tr("not traced: {why}", why=why or tr("the gate is not running")), *unseen])
    whys = st.get("why") or {}
    parts = [tr("who asks the local resolver is noted") if st.get("clients") else
             tr("who asks the local resolver is not known: {why}", why=whys.get("clients") or "?")]
    if not st.get("can_box"):
        parts.append(tr("containers with DNS of their own are not seen: {why}", why=whys.get("boxes") or "?"))
    elif st.get("boxes"):
        parts.append(tr("{n} container(s) watched from inside", n=st["boxes"]))
    return "; ".join([*parts, *unseen])
