"""Arx · dnsearly — las respuestas DNS vistas desde el arranque del host (0.1.2).

Un proceso propio y de larga vida (arx-dnsearly.service) que arranca antes que la red (Before=network-pre.target) y
dura lo que dura el host. Solo escucha las respuestas DNS que llegan a este host, por el mismo mecanismo que
`dnstunnel` (NFLOG, con su grupo y su regla en la tabla inet arx), y guarda en el estado (dns_early.json, 0600, de
root) lo que vio: qué IP salió de qué dominio, los tramos en que escuchaba, el arranque del host al que pertenecen y qué
conexiones TCP existían ya cuando empezó a escuchar. El guardián lo lee (dnstunnel.watched/resolved y flowwatch): una
conexión abierta antes de que él arrancara se juzga con lo que vio este proceso.

Endurecido como el gate: sin red propia (netlink y sockets Unix), sin procesos (seccomp), sin volcados de memoria, con el
sistema de solo lectura salvo su estado. Se va con un apagado, una operación del paquete de Arx o la ventana abierta con
una cuenta, igual que arx.service. Con código nuevo instalado, se reinicia a sí mismo cuando el guardián está mirando el
DNS: el relevo queda vigilado por uno de los dos.

Un tramo vigilado [desde, hasta] dice: la regla estaba en la tabla y el grupo era de este proceso durante todo el tramo,
y toda respuesta que llegó antes de `hasta` ya está en lo guardado. Un cambio de la regla (otra tabla, otra regla) o
mensajes que el núcleo tiró cierran el tramo y abren otro.
"""
from __future__ import annotations

import collections
import contextlib
import errno
import os
import signal
import socket
import struct
import sys
import threading
import time

from arx import config, fdwait, statefile
from arx.i18n import tr
from arx.modules import vitals
from arx.textio import textread

GROUP = 10
# las reglas registran en los dos grupos; cada vigía escucha en uno. En un relevo el nuevo escucha en el que está libre
# antes de que el viejo suelte el suyo: sin un instante en que no escuche nadie
GROUPS = (10, 11)
PREFIX = "arxdnse:"        # las respuestas que llegan
PREFIX_Q = "arxdnseq:"     # las consultas que salen (una respuesta solo se adopta si contesta a una de ellas)
COPY_RANGE = 512
RL_SET = "dnse_rl"
RLQ_SET = "dnse_rlq"
UNIT = "arx-dnsearly.service"
EXIT_BUDGET_S = 7.0    # una salida aceptada, por debajo de su TimeoutStopSec (10 s)
STOP_DEADLINE_S = 9.0  # del SIGTERM a haber salido, decidir incluido: por debajo de su TimeoutStopSec (10 s)
UNIT_PATH = "/etc/systemd/system/arx-dnsearly.service"
# B1: la bajada a una versión que no lo conoce lo deshabilita (fallaría en cada arranque); la marca, en el estado, para
# volver a habilitarlo a la vuelta (service.refresh_maintenance) si lo estaba
REENABLE_MARK = "dnsearly-reenable"
STORE = "dns_early.json"
FORMAT = 1
NFULA_CFG_QTHRESH = 5            # cada respuesta, al momento (sin esperar a juntar 100 o a que pase un segundo)
NFNLGRP_NFTABLES = 7
CHANGES_RCVBUF = 8 * 1024 * 1024   # solo ocupa memoria mientras hay cola
SOL_NETLINK, NETLINK_ADD_MEMBERSHIP = 270, 1
NFNL_SUBSYS_NFTABLES = 10
NFT_MSG_NEWTABLE, NFT_MSG_GETTABLE, NFT_MSG_NEWRULE, NFT_MSG_GETRULE = 0, 1, 6, 7
NFTA_TABLE_NAME, NFTA_TABLE_HANDLE = 1, 4
NFTA_RULE_TABLE, NFTA_RULE_CHAIN, NFTA_RULE_HANDLE = 1, 2, 3
NFPROTO_INET = 1
NLM_F_REQUEST, NLM_F_ACK, NLM_F_DUMP = 0x1, 0x4, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
PERSIST_MIN_S = 2.0       # con respuestas nuevas, como mucho cada 2 s
PERSIST_EVERY_S = 5.0     # sin ellas, el tramo vigilado avanza cada 5 s
LIVE_S = 30.0             # lo guardado hace más que esto ya no dice que se esté escuchando
READ_EVERY_S = 2.0        # el guardián vuelve a mirar el fichero como mucho cada 2 s
RECHECK_S = 60.0          # la regla se comprueba también sin avisos de cambios
POLL_RULE_S = 2.0         # sin avisos de cambios (no se pudo suscribir), cada 2 s
CHECK_MIN_S = 0.25        # con avisos seguidos, la regla se mira como mucho cada 0,25 s
RETRY_S = 15.0            # sin el grupo de NFLOG, se reintenta
CODE_EVERY_S = 30.0       # ¿hay código nuevo instalado?
GUARD_LIVE_S = 20.0       # el guardián mira el DNS si su tramo llegó hasta hace menos de esto
NEW_CODE_MAX_S = 900.0    # con código nuevo y sin el guardián mirando el DNS, como mucho esto con el de antes
FUTURE_S = 5.0            # una hora de lo guardado más allá de ahora (más esto) no se cree
WATCHDOG_EVERY_S = 5.0
BEFORE_MAX = 20000
SPANS_KEEP = 64
DOWN_S = 120.0            # el guardián avisa si lo guardado lleva más que esto sin moverse
TCP_STATES_BUT_LISTEN = ((1 << 13) - 2) & ~(1 << 10)   # todos menos LISTEN (bit 0 no es un estado)
RATE = "100/second burst 200 packets"          # como las respuestas de dnstunnel: sin cgroup, uno común
RATE_EACH = "100/second burst 200 packets"     # y con cgroup, uno por cgroup del socket que la recibe


# ── la regla ─────────────────────────────────────────────────────────────────
def _logs(prefix: str) -> str:
    return " ".join(f'log prefix "{prefix}" group {g}' for g in GROUPS)


def rules_text(present: str, cgroup_key: bool = True) -> str:
    """Lo que falta en la tabla (idempotente; `present` con handles), a su grupo y con un límite por cgroup del socket
    (5.13+) o común: las consultas DNS (UDP y TCP/53) que salen y sus respuestas, solo las de una conversación que
    empezó este host (`ct direction reply`). Si las de antes no son estas, se quitan por su handle y se ponen enteras."""
    from arx.modules.netcover import rule_handles
    resp = rule_handles(present, lambda t: f'"{PREFIX}"' in t)
    asks = rule_handles(present, lambda t: f'"{PREFIX_Q}"' in t)
    groups = lambda t: all(f"group {g}" in t for g in GROUPS)   # noqa: E731
    ok = (len(resp) == 2 and all(groups(t) and (f"@{RL_SET} " in t) == bool(cgroup_key)
                                 and "ct direction reply" in t for _c, _h, t in resp)
          and len(asks) == 2 and all(groups(t) and (f"@{RLQ_SET} " in t) == bool(cgroup_key)
                                     for _c, _h, t in asks))
    lines = [] if ok else [f"delete rule inet arx {c} handle {h}" for c, h, _t in resp + asks]
    for name in (RL_SET, RLQ_SET):
        if cgroup_key and f"set {name} " not in present:
            lines.append(f"add set inet arx {name} {{ typeof socket cgroupv2 level 2; flags dynamic, timeout; "
                         f"timeout 1m; size 4096; }}")
    if not ok:
        def lim(rl_set: str) -> str:
            return (f"update @{rl_set} {{ socket cgroupv2 level 2 limit rate {RATE_EACH} }}" if cgroup_key
                    else f"limit rate {RATE}")
        for match in ("udp dport 53", "tcp dport 53 tcp flags & psh == psh"):
            lines.append(f"add rule inet arx output {match} {lim(RLQ_SET)} " + _logs(PREFIX_Q))
        for match in ("udp sport 53", "tcp sport 53 tcp flags & psh == psh"):
            lines.append(f"add rule inet arx input ct state established ct direction reply {match} {lim(RL_SET)} "
                         + _logs(PREFIX))
    return "\n".join(lines) + ("\n" if lines else "")


def ensure_rules() -> bool:
    """La regla en la tabla de Arx (la crea si falta). La ponen el arranque (`arx service restore`), el guardián y la
    instalación del servicio; el vigía no lanza procesos y solo comprueba que está."""
    from arx.modules import netcover, response
    if not (response._is_linux_root() and response._nft_available()) or not response._nft_setup():
        return False
    cg = netcover._state["cgroup"] if netcover._state.get("cgroup") is not None else netcover.unified_cgroups()
    ok = netcover._nft_text(rules_text(netcover._present() or "", cgroup_key=cg))
    if not ok and cg:   # un núcleo sin `socket cgroupv2` (antes de 5.13): sin el cgroup
        ok = netcover._nft_text(rules_text(netcover._present() or "", cgroup_key=False))
    return ok


# ── el cerrojo del vigía y el relevo entre dos instancias ─────────────────────
# Un vigía que negó su parada queda vivo en su cgroup con la unidad «failed» (systemd no puede matarlo: lo guarda el
# núcleo). Para volver a un estado sano sin un segundo vigía ni un hueco, la instancia que arranca systemd (tras
# reset-failed y start, desde el prerm que falló o desde el guardián) toma el cerrojo; si lo tiene uno vivo, le pide el
# relevo por él. El viejo comprueba que quien lo pide es el vigía de Arx que systemd tiene ahora por la unidad (su
# proceso principal, en el cgroup de la unidad, con el programa de Arx), suelta el grupo de NFLOG con lo visto ya
# guardado, y se va cuando el nuevo lo dice escuchando; si el nuevo no llega a escuchar, vuelve a escuchar él.
# El cerrojo es un flock en su propio directorio de estado (se suelta solo al morir el proceso). El relevo, un socket Unix
# abstracto con un nombre al azar en cada arranque, que el que tiene el cerrojo deja escrito en ese directorio (solo
# root): ningún otro proceso puede tener de antemano el nombre por el que el nuevo encuentra al viejo.
LOCK_FILE = "dnsearly.lock"
HANDOVER_FILE = "dnsearly-handover.json"
HANDOVER_WAIT_S = 10.0       # lo que el viejo espera a que el nuevo escuche, y el nuevo a que el viejo suelte
HANDOVER_RETRY_S = 1.0       # si aceptar o mirar a quien lo pide falla, lo que se espera antes de seguir
HANDOVER_LOCK_S = 15.0       # lo que el nuevo espera a que el viejo se vaya del todo (y deje el cerrojo)
LOCK_AGAIN_S = 15.0       # sin el cerrojo, cada cuánto se vuelve a intentar


def _line(conn) -> bytes:
    """Una línea del otro lado del relevo (como mucho 64 bytes); b"" si se cortó."""
    got = b""
    while not got.endswith(b"\n") and len(got) < 64:
        part = conn.recv(64 - len(got))
        if not part:
            break
        got += part
    return got


def _peer_pid(conn) -> int | None:
    try:
        raw = conn.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), struct.calcsize("3i"))
        pid = struct.unpack("3i", raw)[0]
    except (OSError, struct.error):
        return None
    return pid if pid > 0 else None


def is_dns_watch(pid: int | None, main: bool = False) -> bool:
    """¿Es `pid` un vigía del DNS de Arx: en el cgroup de su unidad, con el programa de Arx y «dns-watch»? Con `main`,
    además el proceso principal que systemd tiene ahora por la unidad (el que acaba de arrancar)."""
    from arx.modules import selfprotect
    if not isinstance(pid, int) or pid <= 0:
        return False
    argv = selfprotect._arx_argv(pid)
    if argv is None and selfprotect._capless():
        # otro vigía no se deja volcar: sin CAP_SYS_PTRACE su ejecutable no se lee. Su orden, sí; lo que lo prueba es su
        # cgroup (el que systemd le dio a la unidad) y, con `main`, que systemd lo tiene por principal
        argv = selfprotect._cmdline_argv(pid)
    if not argv or "dns-watch" not in argv:
        return False
    cg = selfprotect._proc_cgroup(pid)
    if cg is None or cg not in {selfprotect.systemd_unit_cgroup(UNIT), selfprotect._unit_cgroup(UNIT),
                                selfprotect._unit_cgroup(UNIT, selfprotect.LEGACY_CGROUP)}:
        return False
    return not main or selfprotect._systemd_main(UNIT) == pid


def _take_over(w: "Watch", took: socket.socket) -> "Watch":
    """El nuevo, con el viejo listo. Con las reglas en los dos grupos, escucha en el que está libre ANTES de que el viejo
    suelte el suyo (sin un instante en que no escuche nadie); si no, le pide que lo suelte primero. Lo que el viejo guardó
    al soltarlo se lee otra vez, y el grupo de este pasa a ese estado con lo que ya le haya llegado esperando en él."""
    try:
        if rules_dual() and w.bind(GROUPS):
            took.sendall(b"bound\n")
            _line(took)                        # «released», o el corte: el viejo ya soltó o ya no está
        else:
            took.sendall(b"release\n")
            if _line(took).startswith(b"released"):
                w.retry_at = float("-inf")
                w.bind(GROUPS)
            with contextlib.suppress(OSError):
                took.sendall(b"bound\n" if w.sock is not None else b"failed\n")
    except OSError:
        if w.sock is None:
            w.bind(GROUPS)
    finally:
        _close_quiet(took)
    sock, group, changes = w.sock, w.group, w.changes
    w.sock = w.changes = None
    fresh = Watch()
    fresh.sock, fresh.group, fresh.changes = sock, group, changes
    return fresh


def _handover_addr(state: str, token: str) -> str:
    """El nombre del socket del relevo para ese token: abstracto en Linux; donde no los hay, una ruta en su estado."""
    if sys.platform.startswith("linux"):
        return "\0arx-dnsearly-" + token
    return os.path.join(state, f".ho{token[:12]}")      # corto: una ruta de socket Unix cabe en ~100 bytes


class Handover:
    """El cerrojo de este vigía y, para el viejo, quién le pide el relevo."""

    def __init__(self, state: str | None = None):
        self.state = str(state if state is not None else config.state_dir())
        self.addr: str | None = None
        self.lock_fd: int | None = None
        self.held = False         # la última vez, lo tenía otro proceso
        self.why = ""             # o por qué no se pudo tomar
        self.sock: socket.socket | None = None
        self.conn: socket.socket | None = None
        self.asked = threading.Event()
        self.refused: collections.deque = collections.deque(maxlen=16)   # los pid de los últimos que no eran quien toca

    def lock(self) -> bool:
        """True si el cerrojo es de este proceso: el flock de su fichero en el estado; y queda escuchando, en un nombre
        nuevo al azar que deja escrito, a quien pida el relevo. Si no, `held` dice si lo tiene otro proceso, y `why`,
        cualquier otro motivo (con el disco en reposo no se abre para escribir: eso no es que lo tenga otro)."""
        import fcntl
        import secrets
        self.held, self.why = False, ""
        try:
            fd = os.open(os.path.join(self.state, LOCK_FILE),
                         os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except OSError as err:
            self.why = str(err)
            return False
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as err:
            os.close(fd)
            self.held = err.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES)
            self.why = "" if self.held else str(err)
            return False
        token = secrets.token_hex(16)
        addr = _handover_addr(self.state, token)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.bind(addr)
            s.listen(2)
            self._write_holder(token)
        except OSError as err:
            s.close()
            os.close(fd)
            vitals.counted("dnsearly.handover_lock", err)
            self.why = str(err)
            return False
        self.lock_fd, self.sock, self.addr = fd, s, addr
        threading.Thread(target=vitals.keep, args=(self._serve,), name="arx-dnse-handover", daemon=True).start()
        return True

    def _write_holder(self, token: str) -> None:
        """Quién tiene el cerrojo y por qué nombre se le pide el relevo, en el estado (solo root, 0600, por rename)."""
        import json

        from arx.modules import treeops
        path = os.path.join(self.state, HANDOVER_FILE)
        tmp = str(treeops.temp_for(path, f"{HANDOVER_FILE}.{os.getpid()}.tmp"))   # el de su árbol: el núcleo lo deja poner
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as f:
            f.write(json.dumps({"pid": os.getpid(), "token": token}) + "\n")
        os.replace(tmp, path)

    def _holder(self) -> tuple[int, str] | None:
        """(pid, nombre del socket) de quien tiene el cerrojo, de lo que dejó escrito; None si no se puede leer."""
        import json
        try:
            with open(os.path.join(self.state, HANDOVER_FILE), encoding="ascii", newline="\n") as f:
                d = json.loads(f.read(256))
            pid, token = int(d["pid"]), str(d["token"])
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not (len(token) == 32 and all(c in "0123456789abcdef" for c in token)):
            return None
        return pid, _handover_addr(self.state, token)

    def _serve(self) -> None:
        """Atiende a quien pide el relevo mientras el cerrojo sea de este. Lo que falle con uno (también al aceptarlo, sin
        descriptores libres) se cuenta y se sigue con el siguiente: sin este hilo, el nuevo esperaría a que este muera."""
        while (sock := self.sock) is not None:
            conn = None
            try:
                conn, _a = sock.accept()
                pid = _peer_pid(conn)
                conn.settimeout(HANDOVER_WAIT_S)
                if self._asks(conn, pid):
                    self.conn = conn
                    self.asked.set()
                    continue
                self.refused.append(pid)
            except Exception as err:  # noqa: BLE001 - uno que falla no deja sin relevo a los demás
                if self.sock is None:
                    return                     # lo cerró release(): se acabó
                vitals.counted("dnsearly.handover", err)
                time.sleep(HANDOVER_RETRY_S)
            _close_quiet(conn)

    def _asks(self, conn: socket.socket, pid: int | None) -> bool:
        try:
            # primero quién es: a otro no se le espera (quien calla ocuparía este hilo HANDOVER_WAIT_S)
            return is_dns_watch(pid, main=True) and conn.recv(32).startswith(b"handover") and not self.asked.is_set()
        except OSError:
            return False

    def give(self, release, rebind) -> bool:
        """El viejo, pedido el relevo. Con las reglas en los dos grupos, el nuevo ya escucha en el otro («bound») y este
        suelta el suyo con lo visto guardado (`release()`): True, este se va. Con un solo grupo, el nuevo pide antes que
        lo suelte («release»): si después dice que escucha, True; si no, `rebind()` (True si el grupo volvió a este) y
        este sigue salvo que otro lo tenga ya. Si el nuevo se corta antes de nada, este no soltó nada: False."""
        conn = self.conn
        left = False
        try:
            conn.sendall(b"ready\n")
            got = _line(conn)
            if got.startswith(b"bound"):
                release()
                left = True
                with contextlib.suppress(OSError):
                    conn.sendall(b"released\n")
            elif got.startswith(b"release"):
                release()
                conn.sendall(b"released\n")
                left = _line(conn).startswith(b"bound") or not rebind()
        except OSError:
            pass
        _close_quiet(conn)
        self.conn = None
        self.asked.clear()
        return left

    def take(self) -> socket.socket | None:
        """El nuevo, sin el cerrojo: pide el relevo a quien lo tiene, si es el vigía de Arx. El socket, con el viejo
        listo (aún escuchando), o None si no hay relevo."""
        got = self._holder()
        if got is None:
            return None
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(HANDOVER_WAIT_S)
        try:
            s.connect(got[1])
            holder = _peer_pid(s)
            if holder != got[0] or not is_dns_watch(holder):
                self.refused.append(holder)
                raise OSError(errno.EPERM, "not Arx's DNS watch")
            s.sendall(b"handover\n")
            if not _line(s).startswith(b"ready"):
                raise OSError(errno.EPROTO, "not ready")
        except OSError:
            _close_quiet(s)
            return None
        return s

    def lock_wait(self, budget: float = HANDOVER_LOCK_S) -> bool:
        end = time.monotonic() + budget
        for _ in range(max(1, int(budget / 0.1)) + 1):   # también por vueltas: un reloj que no avanza no lo alarga
            if self.lock():
                return True
            if not self.held or time.monotonic() >= end:
                return False                  # esperar solo sirve si lo tiene otro
            if not _loading["told"]:
                _loading_step()               # lo que se le espera cuenta para decir a systemd que está listo
            time.sleep(0.1)
        return False

    def close(self) -> None:
        s, self.sock = self.sock, None
        _close_quiet(s)
        _close_quiet(self.conn)
        if self.addr is not None and not self.addr.startswith("\0"):
            with contextlib.suppress(OSError):
                os.unlink(self.addr)          # el socket con ruta (donde no hay abstractos)
        fd, self.lock_fd = self.lock_fd, None
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)                  # suelta el flock


# ── netlink: el grupo de NFLOG y la regla vista desde el núcleo ──────────────
def _subscribe(group: int = GROUP) -> socket.socket:
    """El grupo de NFLOG de este proceso, con ACK (si es de otro programa, lanza) y entregando cada mensaje al momento."""
    from arx.modules import dnswatch
    sock = dnswatch._new_socket()
    try:
        sock.bind((0, 0))
        attr = dnswatch._attr
        for fam in (socket.AF_INET, socket.AF_INET6):
            dnswatch._config(sock, fam, 0, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_PF_BIND)))
        dnswatch.bind_and_mode(sock, group, struct.pack("!IBB", COPY_RANGE, dnswatch.COPY_PACKET, 0))
        dnswatch._config_checked(sock, socket.AF_UNSPEC, group, attr(NFULA_CFG_QTHRESH, struct.pack("!I", 1)))
        sock.setblocking(False)
    except BaseException:
        sock.close()
        raise
    return sock


def _changes_socket() -> socket.socket | None:
    """Los avisos de cambios de nf_tables (cualquier regla, de cualquier tabla): la regla se comprueba al momento. Vaciar una tabla
    con muchas reglas son cientos de KB de avisos de golpe, y el último dice quién fue: el búfer de serie no los aguanta."""
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 12)
        for opt in (getattr(socket, "SO_RCVBUFFORCE", 33), socket.SO_RCVBUF):
            try:
                s.setsockopt(socket.SOL_SOCKET, opt, CHANGES_RCVBUF)
                break
            except OSError:   # sin permiso para pasar del tope del sistema: lo que él dé
                continue
        s.bind((0, 0))
        s.setsockopt(SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, NFNLGRP_NFTABLES)
        return s
    except (OSError, AttributeError, ValueError):
        return None


def _attrs(data: bytes, off: int, end: int) -> dict[int, bytes]:
    out = {}
    while off + 4 <= end:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4 or off + alen > end:
            break
        out.setdefault(atype & 0x3FFF, data[off + 4:off + alen])
        off += (alen + 3) & ~3
    return out


def _nft_request(msg: int, attrs: bytes, dump: bool, timeout: float = 2.0) -> list[tuple[int, bytes]] | int:
    """Una petición a nf_tables. [(tipo, cuerpo tras nfgenmsg)] de la respuesta, o el errno del núcleo (positivo)."""
    body = struct.pack("=BBH", NFPROTO_INET, 0, 0) + attrs
    flags = NLM_F_REQUEST | (NLM_F_DUMP if dump else 0)
    req = struct.pack("=IHHII", 16 + len(body), (NFNL_SUBSYS_NFTABLES << 8) | msg, flags, 1, 0) + body
    out: list[tuple[int, bytes]] = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as s:
        s.settimeout(timeout)
        s.bind((0, 0))
        s.send(req)
        while True:
            data = s.recv(1 << 17)
            if not data:
                return out
            off = 0
            while off + 16 <= len(data):
                ln, typ = struct.unpack_from("=IH", data, off)
                if ln < 16 or off + ln > len(data):
                    return out
                if typ == NLMSG_ERROR:
                    code = struct.unpack_from("=i", data, off + 16)[0] if ln >= 20 else -errno.EIO
                    return -code if code else out
                if typ == NLMSG_DONE:
                    return out
                if typ >> 8 == NFNL_SUBSYS_NFTABLES and ln >= 20:
                    out.append((typ & 0xFF, bytes(data[off + 20:off + ln])))
                off += (ln + 3) & ~3
            if not dump:
                return out


def _nla(atype: int, value: bytes) -> bytes:
    raw = struct.pack("=HH", 4 + len(value), atype) + value
    return raw + b"\0" * ((-len(raw)) % 4)


def _rule_handles(chain: bytes, needle: bytes) -> list[int] | None:
    rules = _nft_request(NFT_MSG_GETRULE, _nla(NFTA_RULE_TABLE, b"arx\0") + _nla(NFTA_RULE_CHAIN, chain + b"\0"),
                         dump=True)
    if isinstance(rules, int):
        return None
    mine = []
    for typ, body in rules:
        if typ != NFT_MSG_NEWRULE or needle not in body:
            continue
        h = _attrs(body, 0, len(body)).get(NFTA_RULE_HANDLE)
        if h and len(h) >= 8:
            mine.append(struct.unpack("!Q", h[:8])[0])
    return sorted(mine)


def rules_dual() -> bool:
    """¿Registran las reglas de este vigía en los dos grupos (cada una lleva su prefijo una vez por grupo)? Sin eso, un
    relevo no puede escuchar en el otro grupo antes de soltar este."""
    try:
        for chain, needle in ((b"input", PREFIX.encode() + b"\0"), (b"output", PREFIX_Q.encode() + b"\0")):
            rules = _nft_request(NFT_MSG_GETRULE, _nla(NFTA_RULE_TABLE, b"arx\0") + _nla(NFTA_RULE_CHAIN, chain + b"\0"),
                                 dump=True)
            if isinstance(rules, int):
                return False
            mine = [body for typ, body in rules if typ == NFT_MSG_NEWRULE and needle in body]
            if len(mine) != 2 or any(body.count(needle) < len(GROUPS) for body in mine):
                return False
    except OSError:
        return False
    return True


def rule_identity() -> tuple | None:
    """(handle de la tabla inet arx, handles de las reglas de este vigía) tal como los tiene el núcleo, o None si la
    tabla o las reglas no están. Un handle no se reutiliza: misma identidad = las mismas reglas, sin pausa entre medias."""
    try:
        got = _nft_request(NFT_MSG_GETTABLE, _nla(NFTA_TABLE_NAME, b"arx\0"), dump=False)
        if isinstance(got, int) or not got:
            return None
        table = _attrs(got[0][1], 0, len(got[0][1])).get(NFTA_TABLE_HANDLE)
        answers = _rule_handles(b"input", PREFIX.encode() + b"\0")
        asks = _rule_handles(b"output", PREFIX_Q.encode() + b"\0")
    except OSError:
        return None
    if table is None or answers is None or asks is None or len(answers) != 2 or len(asks) != 2:
        return None
    return (struct.unpack("!Q", table[:8])[0] if len(table) >= 8 else table, tuple(answers), tuple(asks))


# ── lo que dice el host al empezar ───────────────────────────────────────────
def boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii", newline="\n") as f:
            return f.read(64).strip()
    except OSError:
        return ""


def network_up(proc: str = "/proc") -> bool:
    """¿Tiene ya el host red fuera de sí mismo (una ruta por una interfaz que no es lo, sin contar las de enlace local
    de IPv6)? Antes de eso nadie pudo resolver un nombre en Internet."""
    try:
        with open(f"{proc}/net/route", encoding="ascii", newline="\n") as f:
            next(f, None)
            if any(len(p) > 1 and p[0] != "lo" for p in (ln.split() for ln in f)):
                return True
    except OSError:
        return True   # sin poder mirarlo, se supone que sí (nada se afirma de antes)
    try:
        with open(f"{proc}/net/ipv6_route", encoding="ascii", newline="\n") as f:
            for ln in f:
                p = ln.split()
                if len(p) < 10 or p[9] == "lo":
                    continue
                if p[0].startswith(("fe80", "ff")):
                    continue
                return True
    except OSError:
        pass
    return False


def uptime(proc: str = "/proc") -> float | None:
    """Segundos desde el arranque del host (el reloj del núcleo: no salta si el de pared se corrige)."""
    try:
        with open(f"{proc}/uptime", encoding="ascii", newline="\n") as f:
            return float(f.read(64).split()[0])
    except (OSError, ValueError, IndexError):
        return None


def tcp_cookies() -> set[int] | None:
    """Las conexiones TCP que existen ahora en el espacio de red del host (todas menos las de escucha), por su cookie."""
    from arx.modules import flowwatch
    socks = flowwatch.dump_tcp(states=TCP_STATES_BUT_LISTEN)
    if socks is None:
        return None
    return {s["cookie"] for s in socks if isinstance(s.get("cookie"), int)}


def code_id(argv0: str | None = None) -> str:
    """Qué código corre (el fichero que lanzó Arx, la unidad y el intérprete): si cambia, hay otra versión instalada."""
    argv0 = argv0 if argv0 is not None else (sys.argv[0] if sys.argv else "")
    parts = []
    for path in (os.path.realpath(argv0) if argv0 else "", UNIT_PATH, _python()):
        try:
            st = os.stat(path)
            parts.append(f"{path}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}")
        except OSError:
            parts.append(f"{path}:-")
    snap = os.environ.get("SNAP_NAME")
    if snap:
        parts.append(os.path.realpath(f"/snap/{snap}/current"))
    return "|".join(parts)


def _python() -> str:
    return os.path.realpath(sys.executable) if sys.executable else ""


def _packages_moving() -> bool:
    """¿Hay una operación de paquetes a medias? Un Python a medio instalar no arranca."""
    from arx.modules import pkgtx
    try:
        return pkgtx.open_now()
    except Exception as e:  # noqa: BLE001 - sin saberlo, como si no
        vitals.swallowed("dnsearly._packages_moving", e)
        return False


def guard_watching(now: float | None = None) -> bool:
    """¿El guardián está mirando el DNS ahora (su último tramo guardado llega hasta hace poco)?"""
    now = time.time() if now is None else now
    from arx.modules import dnstunnel
    path = config.state_dir() / "dns_seen.json"
    beaten = config.beaten(path)
    data = dnstunnel.stretch(config.read_json(path, {}) or {}, beaten)
    cov = data.get("coverage") if isinstance(data.get("coverage"), list) else []
    if not cov or not (isinstance(cov[-1], list) and len(cov[-1]) == 2):
        return False
    try:
        end = float(cov[-1][1])
    except (TypeError, ValueError):
        return False
    return 0 <= now - end <= GUARD_LIVE_S


# ── el apagado, sin lanzar procesos ──────────────────────────────────────────
def shutting_down() -> bool | None:
    """¿Hay un apagado o un reinicio en curso? Lo mismo que el guardián (selfprotect.shutting_down: los trabajos de
    systemd por su socket, sin lanzar procesos, o PID 1 ya es systemd-shutdown); si no se pudieron leer, lo que sepa el
    gate, que lo comprueba él mismo. None si nadie lo pudo decir: quien decide vuelve a mirar."""
    from arx.modules import selfprotect
    down = selfprotect.shutting_down()
    if down is not None:
        return down
    st = selfprotect.ask_gate({"op": "status"}, timeout=1.5) or {}
    return True if st.get("shutdown") else None


# ── el vigía (arx-dnsearly.service) ──────────────────────────────────────────
class Watch:
    """El estado del proceso: lo que se escucha, los tramos y lo que se guarda."""

    def __init__(self, path=None, now=time.time):
        self.path = path if path is not None else config.state_dir() / STORE
        self.now = now
        self.boot = boot_id()
        self.resolved: collections.OrderedDict = collections.OrderedDict()
        self.asked: collections.OrderedDict = collections.OrderedDict()
        self.unasked = 0
        self.spans: list[list[float]] = []
        self.span: list[float] | None = None
        self.sock = None
        self.group: int | None = None
        self.changes = None
        self.ident = None
        self.rule_ok: float | None = None
        self.checked = float("-inf")
        self.pending = False
        self.bound_error: str | None = None
        self.retry_at = 0.0
        self.before_at: float | None = None
        self.before: list[int] = []
        self.net_up: bool | None = None
        self.boot_s: float | None = None
        self.started = now()
        self.saved = float("-inf")
        self.dirty = True
        self.said, self.whole = None, float("-inf")   # lo último que se escribió entero, y cuándo
        self.answers = 0
        self.refused = 0
        self.refused_at: float | None = None
        self.unheard = 0                             # de esas, las negadas sin que el gate contestara, y la última
        self.unheard_at: float | None = None
        self.restart: str | None = None
        self.code = code_id()
        self.code_at = float("-inf")
        self.new_code_since: float | None = None
        self._load()

    # lo de antes: respuestas en plazo (de cualquier arranque) y, del mismo arranque, tramos y conexiones de entonces
    def _load(self) -> None:
        from arx.modules import dnstunnel, selfnet
        beaten = config.beaten(self.path)
        data = stretch(config.read_json(self.path, {}) or {}, beaten)
        now = self.now()
        res = data.get("resolved") if isinstance(data.get("resolved"), dict) else {}
        rows = []
        for ip, v in res.items():
            if isinstance(v, list) and len(v) == 2 and isinstance(v[1], (int, float)) and selfnet.canon(ip) == ip \
                    and 0 <= now - float(v[1]) <= dnstunnel.RESOLVED_TTL_S:
                rows.append((float(v[1]), ip, str(v[0])[:253]))
        for when, ip, dom in sorted(rows)[-dnstunnel.RESOLVED_MAX:]:
            self.resolved[ip] = (dom, when)
        old = data.get("coverage") if isinstance(data.get("coverage"), list) else []
        self.spans = sorted([float(a), float(b)] for a, b in (x for x in old if isinstance(x, list) and len(x) == 2)
                            if isinstance(a, (int, float)) and isinstance(b, (int, float)) and a <= b <= now
                            and now - b <= dnstunnel.COVERAGE_KEEP_S)[-SPANS_KEEP:]
        if self.boot and data.get("boot") == self.boot:
            if isinstance(data.get("before_at"), (int, float)) and data["before_at"] <= now \
                    and isinstance(data.get("before"), list):
                self.before_at = float(data["before_at"])
                self.before = [int(c) for c in data["before"] if isinstance(c, int)][:BEFORE_MAX]
            self.net_up = data.get("net_up") if isinstance(data.get("net_up"), bool) else None
            self.boot_s = data.get("boot_s") if isinstance(data.get("boot_s"), (int, float)) else None
            self.refused = int(data.get("refused") or 0) if isinstance(data.get("refused"), int) else 0
            self.refused_at = data.get("refused_at") if isinstance(data.get("refused_at"), (int, float)) else None
            self.unheard = data["unheard"] if isinstance(data.get("unheard"), int) else 0
            self.unheard_at = data.get("unheard_at") if isinstance(data.get("unheard_at"), (int, float)) else None
            self.first_of_boot = False
        else:
            self.first_of_boot = True

    # ── escuchar ─────────────────────────────────────────────────────────────
    def bind(self, groups: tuple = (GROUP,)) -> bool:
        """El grupo de NFLOG: el primero de `groups` que esté libre (en un relevo, el que no tiene el vigía viejo)."""
        if self.sock is not None:
            return True
        if self.now() < self.retry_at:
            return False
        err = None
        for g in groups:
            try:
                self.sock = _subscribe(g)
                self.group, self.bound_error = g, None
                break
            except OSError as e:
                err = e
        if self.sock is None:
            self.bound_error = f"{type(err).__name__}: {err.strerror or err}"[:160]
            self.retry_at = self.now() + RETRY_S
            self.dirty = True
            return False
        if self.changes is None:
            self.changes = _changes_socket()
        return True

    def _open(self, at: float) -> None:
        if self.span is None:
            self.span = [at, at]
            self.spans.append(self.span)
            del self.spans[:-SPANS_KEEP]
            self.dirty = True

    def _close(self) -> None:
        if self.span is not None:
            self.span = None
            self.dirty = True

    def check_rule(self) -> None:
        """La regla, vista desde el núcleo: la misma identidad sigue el tramo; otra (o ninguna) lo cierra."""
        ident = rule_identity()
        self.checked = self.now()
        if ident is None or ident != self.ident:
            self._close()
        self.ident = ident
        if ident is not None and self.sock is not None:
            self.rule_ok = self.now()
            if self.span is None:
                self._open(self.rule_ok)
                self._note_start(self.rule_ok)
        else:
            self.rule_ok = None

    def _note_start(self, at: float) -> None:
        """El primer tramo de este arranque: si aún no había red, qué conexiones existían ya (las demás se abrieron
        después de este momento, mientras se escuchaba)."""
        if not self.first_of_boot or self.before_at is not None or self.net_up is not None:
            return
        self.boot_s = uptime()
        self.net_up = network_up()
        if self.net_up:
            return
        when = self.now()
        cookies = tcp_cookies()
        if cookies is not None and len(cookies) <= BEFORE_MAX:
            self.before_at, self.before = when, sorted(cookies)
        self.dirty = True

    def _drain_changes(self) -> bool:
        """¿Hubo cambios en nf_tables desde la última vez (o se perdieron avisos)?"""
        if self.changes is None:
            return self.now() - self.checked >= POLL_RULE_S
        changed = False
        while True:
            try:
                data = self.changes.recv(1 << 16)
            except BlockingIOError:
                return changed
            except OSError as e:
                if e.errno == errno.ENOBUFS:
                    changed = True
                    continue
                self.changes = _close_quiet(self.changes)
                return True
            if not data:
                return changed
            changed = True

    def _drain_answers(self) -> bool:
        """Lee todo lo que hay en el grupo. False si el núcleo tiró mensajes (o el socket falló)."""
        from arx.modules import dnstunnel, dnswatch, netcover
        lost = False
        while self.sock is not None:
            try:
                data = self.sock.recv(1 << 16)
            except BlockingIOError:
                break
            except OSError as e:
                if e.errno == errno.ENOBUFS:
                    lost = True
                    continue
                self.sock = _close_quiet(self.sock)
                self.bound_error = f"{type(e).__name__}: {e.strerror or e}"[:160]
                self.retry_at = self.now()
                return False
            now = self.now()
            for prefix, _uid, payload in netcover.packets(data):
                if prefix == PREFIX_Q:   # una consulta de este host: su respuesta se podrá adoptar
                    try:
                        dnstunnel.note_asked(payload, now, self.asked)
                    except Exception:  # noqa: BLE001
                        pass
                    continue
                if prefix != PREFIX:
                    continue
                try:
                    r = dnstunnel.response_of(payload)
                    asked = bool(r) and dnstunnel.was_asked(payload, now, self.asked)
                except Exception:  # noqa: BLE001 - un paquete que no se entiende no para la escucha
                    r, asked = None, False
                if not r:
                    continue
                if not asked:   # nadie de este host lo preguntó: no se adopta
                    self.unasked += 1
                    continue
                dom = dnswatch.registrable(r[1])
                for ip in r[3][:8]:
                    self.resolved.pop(ip, None)
                    self.resolved[ip] = (dom, now)
                self.answers += 1
                self.dirty = True
            while len(self.resolved) > dnstunnel.RESOLVED_MAX:
                self.resolved.popitem(last=False)
        return not lost

    def step(self, wait: float = 1.0) -> None:
        """Una vuelta: espera algo (o `wait`), mira la regla, lee las respuestas y alarga (o corta) el tramo."""
        fresh = self.sock is None
        if not self.bind():
            self._close()
            self.persist()
            time.sleep(wait)
            return
        if fresh:
            self.checked = float("-inf")   # un grupo recién suscrito: la regla se mira ya
        # con un cambio pendiente de mirar, solo se espera a las respuestas (una ráfaga de cambios no hace girar el bucle)
        socks = [s for s in (self.sock, None if self.pending else self.changes) if s is not None]
        if self.pending:
            wait = min(wait, max(0.0, self.checked + CHECK_MIN_S - self.now()))
        try:
            fdwait.wait(socks, (), wait)
        except (OSError, ValueError):
            pass
        t0 = self.now()
        changed = self._drain_changes() or self.pending
        if changed and t0 - self.checked < CHECK_MIN_S:
            self.pending = True   # se mira en un momento; hasta entonces el tramo no avanza
        elif changed or t0 - self.checked >= RECHECK_S:
            self.pending = False
            self.check_rule()
        elif self.ident is not None and self.changes is not None:
            self.rule_ok = t0   # ningún cambio en nf_tables hasta este momento: la regla sigue
        ok = self._drain_answers()
        if not ok:   # se perdieron respuestas: el tramo acaba donde se sabía todo, y sigue otro desde ahora
            self._close()
            if self.sock is not None and self.ident is not None:
                self._open(self.now())
            return
        if self.span is not None and self.rule_ok is not None and not self.pending:
            self.span[1] = max(self.span[1], min(self.rule_ok, t0))
        self.persist()

    # ── guardar ──────────────────────────────────────────────────────────────
    def snapshot(self) -> dict:
        from arx.modules import dnstunnel
        now = self.now()
        return {"v": FORMAT, "boot": self.boot, "pid": os.getpid(), "code": self.code, "started": round(self.started, 3),
                "at": round(now, 3), "listening": self.span is not None, "bound": self.sock is not None,
                "rule": self.ident is not None, "error": self.bound_error, "answers": self.answers,
                "unasked": self.unasked, "new_code_since": self.new_code_since,
                "coverage": [[round(a, 3), round(b, 3)] for a, b in self.spans
                             if now - b <= dnstunnel.COVERAGE_KEEP_S],
                "before_at": round(self.before_at, 3) if self.before_at is not None else None,
                "before": list(self.before) if self.before_at is not None else [], "net_up": self.net_up,
                "boot_s": round(self.boot_s, 3) if self.boot_s is not None else None,
                "resolved": {ip: [dom, round(t, 3)] for ip, (dom, t) in self.resolved.items()
                             if now - t <= dnstunnel.RESOLVED_TTL_S},
                "refused": self.refused, "refused_at": self.refused_at, "restart": self.restart,
                "unheard": self.unheard, "unheard_at": self.unheard_at,
                "silenced": vitals.silenced_status(5)}   # 05-B R7: lo que este proceso apartó sin decir nada

    def persist(self, force: bool = False) -> bool:
        from arx.modules import dnstunnel
        now = self.now()
        due = now - self.saved >= (PERSIST_MIN_S if self.dirty else PERSIST_EVERY_S)
        if not (force or due):
            return False
        self.saved, forced = now, force or self.dirty
        # su directorio no va después de los montajes (ver unit_text): uno que se desmonta con el vigía en marcha (un
        # montaje de red, en un apagado) se ve aquí, antes de escribir, y lo que queda en su lugar no se toca
        if config.places_differ() and _away_now():
            config.disk_rest(True)
            return False
        snap = self.snapshot()
        cov = snap["coverage"]
        said = {**snap, "at": None, "coverage": cov[:-1], "from": cov[-1][0] if cov else None}
        if not forced and snap["listening"] and cov and now - cov[-1][1] < PERSIST_EVERY_S and said == self.said \
                and 0 <= now - self.whole < dnstunnel.PERSIST_WHOLE_S and config.beat(self.path, cov[-1][1]):
            return True   # solo se alargó el tramo de ahora: basta con la fecha del fichero (stretch, al leerlo)
        self.said = None
        try:
            config.write_json(self.path, snap)
        except (OSError, TypeError, ValueError):
            return False
        self.said, self.whole = said, now
        self.dirty = False
        return True

    def refused_stop(self, event: dict | None = None, unheard: bool = False) -> None:
        """Una parada negada. `unheard`: el gate no contestó; si había una ventana abierta lo sabe el guardián."""
        self.refused += 1
        self.refused_at = self.now()
        if unheard:
            self.unheard += 1
            self.unheard_at = self.refused_at
        self.dirty = True
        print(tr("⚠ DNS watch: someone tried to stop it without an Arx account; it keeps listening"), flush=True)
        self.persist(force=True)

    def new_code(self) -> bool:
        """¿Hay otro código instalado y el guardián mira el DNS? Entonces este proceso se va (systemd lo vuelve a
        arrancar con el nuevo) sin dejar el DNS sin mirar, y sin una operación de paquetes a medias."""
        now = self.now()
        if now - self.code_at < CODE_EVERY_S:
            return False
        self.code_at = now
        if code_id() == self.code:
            self.new_code_since = None
            return False
        if self.new_code_since is None:
            self.new_code_since = now
            self.dirty = True
        try:
            if guard_watching(now) and not _packages_moving():
                return True
        except Exception:  # noqa: BLE001
            pass
        # sin el guardián mirando el DNS, como mucho NEW_CODE_MAX_S con el código de antes: luego se releva igual
        # (el tramo vigilado se corta un instante y se dice)
        if now - self.new_code_since >= NEW_CODE_MAX_S:
            self.restart = "code-late"
            return True
        return False

    def close(self) -> None:
        self._close()
        for s in (self.sock, self.changes):
            _close_quiet(s)
        self.sock = self.changes = None


def _close_quiet(s) -> None:
    try:
        if s is not None:
            s.close()
    except OSError:
        pass
    return None


# todo lo que usa el bucle, cargado antes de empezar: el código instalado puede cambiar bajo este proceso (una
# actualización) y lo que se cargara después vendría de otra versión
PRELOAD = ("fcntl", "termios", "arx.sdbus", "arx.config", "arx.i18n", "arx.locale_es", "arx.accounts", "arx.modules.dnswatch",
           "arx.modules.netcover", "arx.modules.dnstunnel", "arx.modules.dnsowner", "arx.modules.selfnet", "arx.modules.flowwatch",
           "arx.modules.selfprotect", "arx.modules.upgrade_permit", "arx.modules.gate", "arx.modules.pkgdb",
           "arx.modules.pkgtx", "arx.modules.exeid",
           "arx.modules.fsworker", "arx.modules.safepath", "arx.modules.response")


READY_BY_S = 15.0       # desde que el proceso nació: con su código aún cargando, READY ya, y el arranque del host sigue
_loading = {"told": False}


def _age_s() -> float:
    """Segundos desde que nació este proceso (cargar el código cuenta desde ahí, no desde la primera línea de aquí)."""
    try:
        with open("/proc/self/stat", "rb") as fh:
            ticks = int(fh.read().rpartition(b")")[2].split()[19])
        return max(0.0, time.clock_gettime(time.CLOCK_BOOTTIME) - ticks / os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError, IndexError, AttributeError):
        return 0.0


def _tell_systemd(msg: str) -> None:
    """Un aviso a systemd sin cargar el gate (lo que se está cargando es él)."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | getattr(socket, "SOCK_CLOEXEC", 0)) as s:
            s.connect("\0" + addr[1:] if addr.startswith("@") else addr)
            s.sendall(msg.encode())
    except OSError as _err:
        vitals.swallowed("dnsearly._tell_systemd", _err)


def _loading_step() -> None:
    """Entre paso y paso de la carga. Un host lento u ocupado tarda más que otros en compilar el código: pasados
    READY_BY_S, lo que espera a esta unidad sigue su camino y ella termina de cargar; nunca vuelve a empezar por lenta."""
    if _loading["told"]:
        _tell_systemd("WATCHDOG=1")
    elif _age_s() >= READY_BY_S:
        _loading["told"] = True
        _tell_systemd("READY=1")


def _preload() -> None:
    import importlib
    for name in PRELOAD:
        _loading_step()
        try:
            importlib.import_module(name)
        except Exception:  # noqa: BLE001 - lo que no esté (otro sistema) no impide escuchar
            continue
    tr("on")


PENDING_EVERY_S = 5.0   # arrancado con un apagado sin terminar: cada cuánto se mira si sigue


def _shutdown_pending() -> bool:
    """¿Arranca con un apagado en curso? Lo mismo que decide el gate (selfprotect.shutdown_pending)."""
    from arx.modules import selfprotect
    try:
        return selfprotect.shutdown_pending() is True
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, como siempre
        vitals.swallowed("dnsearly._shutdown_pending", _err)
        return False


def _shutdown_over(wait) -> bool:
    """¿Ya no sigue el apagado con el que arrancó? (selfprotect.ShutdownWait)"""
    try:
        return wait.over()
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, sigue como está
        vitals.swallowed("dnsearly._shutdown_over", _err)
        return False


GATE_WAIT_S = 300.0   # al arrancar sin los directorios que publica el gate: lo más que se esperan


def _own_places() -> list[str]:
    """Lo que el vigía mira: su directorio de estado (lo único donde escribe) y el de configuración (lo que decide su
    parada). Con otro sistema de ficheros encima del de configuración, sigue con lo último que leyó de él."""
    return [str(d) for d in (config.existing_state_dir(), config.existing_config_dir()) if d is not None]


def _away_now() -> bool:
    try:
        return bool(config.places_away())
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, como está
        vitals.swallowed("dnsearly._away_now", _err)
        return False


def _quietly_places() -> bool:
    """¿Ya publicó el gate los directorios de este arranque? (los toma: selfprotect.service_places)"""
    from arx.modules import selfprotect
    try:
        return selfprotect.service_places(_own_places())
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, aún no
        vitals.swallowed("dnsearly._quietly_places", _err)
        return False


def run_service(cfg: dict | None = None) -> int:
    """`arx service dns-watch` (lo lanza arx-dnsearly.service)."""
    if not sys.platform.startswith("linux"):
        print(tr("The DNS watch needs Linux (NFLOG)."))
        return 1
    cfg = config.load_config() if cfg is None else cfg
    _preload()
    from arx.modules import gate, selfprotect
    vitals.release_loading()
    gate._no_core_dumps()
    gate._forbid_processes(label=tr("DNS watch"))
    if not gate._seccomp_no_processes():
        print(tr("⚠ DNS watch: the kernel barrier against new processes is not in place ({why})",
                 why=gate._seccomp_state["why"]), flush=True)
    _loading_step()
    w = Watch()
    # 0.1.2 · apagado: arrancado con un apagado sin terminar (lo arranca el gate cuando lleva más de 5 min): escucha sin
    # escribir su estado en el disco, que se va a desmontar; si el apagado se cancela, vuelve a guardarlo
    # (y si sus directorios no son los de este arranque, tampoco: se desmontaron y no han vuelto; los que dejó el gate)
    # sus directorios son los que publica el gate (arranca después de sus montajes, también de uno de red): hasta que
    # los publica, nada se escribe en su lugar
    awaiting = False
    try:
        awaiting = not selfprotect.service_places(_own_places())
        config.enforce_rest()            # con el disco en reposo, nada escribe en sus directorios por ningún camino
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, los de ahora
        vitals.swallowed("dnsearly.run_service.places", _err)
    since = time.monotonic()
    pending = _shutdown_pending()
    pending_wait = selfprotect.ShutdownWait()
    resting = pending or awaiting or bool(config.places_away())
    if resting:
        config.disk_rest(True)
    last_pending = time.monotonic()
    # la vuelta del hilo principal y lo que hace el hilo que decide la parada (anotar una parada negada, la salida), de
    # uno en uno; el mismo hilo puede volver a tomarlo (sin hilo que decida, el manejador corre dentro de una vuelta)
    stepping = threading.RLock()

    def refused(entry: dict) -> None:
        got = stepping.acquire(timeout=2)
        try:
            w.refused_stop(entry, unheard=policy.unheard)
        finally:
            if got:
                stepping.release()

    def leaving(why: str) -> None:
        """Lo último antes de salir (desde el hilo que decide la parada): la vuelta que esté a medias termina antes (como
        mucho 2 s), y el hilo principal ya no empieza otra."""
        stepping.acquire(timeout=2)
        print(tr("DNS watch: stopping ({why})", why=why), flush=True)
        try:
            w._drain_answers()
            w.close()
            if config.places_away():     # en un apagado, su directorio pudo desmontarse ya: nada en su lugar
                config.disk_rest(True)
            w.persist(force=True)
        except Exception as _err:  # noqa: BLE001 - salir no depende de poder guardar
            vitals.swallowed("dnsearly.run_service.leaving", _err)
    policy = selfprotect.StopPolicy(cfg, record=refused, shutdown=shutting_down, live_settings=True,
                                    unit=UNIT, on_leave=leaving, exit_budget=EXIT_BUDGET_S,
                                    stop_deadline=STOP_DEADLINE_S, gate_vouches=True)
    policy.install()
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGIO, signal.SIG_IGN)      # nada suyo la usa: no lo termina
    last_dog = float("-inf")
    ho = Handover()
    handed = [False]
    told_lock = [False]

    def unlocked() -> None:
        if told_lock[0]:
            return
        told_lock[0] = True
        print(tr("⚠ DNS watch: another process holds its lock and is not Arx's DNS watch") if ho.held else
              tr("⚠ DNS watch: could not take its lock ({why})", why=ho.why), flush=True)
    try:
        if not ho.lock():
            # otro vigía vivo tiene el cerrojo (uno que negó su parada y quedó en su cgroup): el relevo
            took = ho.take()
            if took is not None:
                w = _take_over(w, took)
                print(tr("DNS watch: took over from the instance that was still running"), flush=True)
            else:
                w.bind()
            # con el disco en reposo (al arrancar, hasta que el gate publica sus directorios) no se puede tomar: se toma
            # en cuanto termina, en el bucle; la red y el gate del equipo esperan a que este vigía esté listo
            if not resting and not ho.lock_wait():
                unlocked()
        else:
            w.bind()
        if w.sock is not None:
            w.check_rule()
        w.persist(force=True)
        _loading["told"] = True
        gate._sd_notify("READY=1")
        print(tr("DNS watch: {state}", state=tr("listening") if w.span is not None else
                 (w.bound_error or tr("waiting for its rule in the inet arx table"))), flush=True)
        lock_at = time.monotonic() + LOCK_AGAIN_S
        while True:
            if ho.lock_fd is None and not resting and time.monotonic() >= lock_at:
                lock_at = time.monotonic() + LOCK_AGAIN_S
                if not ho.lock():
                    unlocked()
            if ho.asked.is_set():
                # el vigía que systemd arrancó por esta unidad pide el relevo: lo visto, guardado; el grupo, suyo
                def release():
                    with stepping:
                        w._drain_answers()
                        w.close()
                        w.persist(force=True)

                def rebind():
                    with stepping:
                        w.retry_at = float("-inf")
                        return w.bind(GROUPS)
                if ho.give(release, rebind):
                    print(tr("DNS watch: handed over to the new instance"), flush=True)
                    handed[0] = True     # el estado ya es del nuevo: este no lo vuelve a escribir al salir
                    return 0
            with stepping:
                w.step()
            policy.poll()   # R7b: un SIGTERM apuntado sin el hilo que decide (o el hilo, vivo otra vez)
            if not resting and time.monotonic() - last_pending >= PENDING_EVERY_S:
                last_pending = time.monotonic()
                if _away_now():                  # un directorio desmontado con el vigía en marcha: el disco, en reposo
                    resting = True
                    config.disk_rest(True)
            if resting and time.monotonic() - last_pending >= PENDING_EVERY_S:
                last_pending = time.monotonic()
                if pending and _shutdown_over(pending_wait):
                    pending = False
                if awaiting and not pending:
                    if _quietly_places():
                        awaiting = False
                        if config.places_differ():
                            # su espacio de montajes se fijó al arrancar, antes de un montaje: uno nuevo, para verlo
                            print(tr("DNS watch: the mount of its directory arrived after it started; starting again "
                                     "to see it"), flush=True)
                            return 0
                    elif time.monotonic() - since >= GATE_WAIT_S:
                        awaiting = False         # sin gate que los publique: los de ahora
                if not pending and not awaiting:   # con los directorios de este arranque (config.places_away)
                    config.disk_rest(False)
                    resting = config.disk_resting()
                    lock_at = time.monotonic()
                    if resting and config.places_stale():
                        # arrancó con su directorio desmontado: su espacio de montajes no ve el montaje que volvió
                        print(tr("DNS watch: the mount of its directory arrived after it started; starting again "
                                 "to see it"), flush=True)
                        return 0
                    if resting and (config.rest_held() or 0) >= selfprotect.REMOUNT_WAIT_S and \
                            [p for p in config.places_away() if p not in config.places_held()]:
                        # su espacio de montajes se fijó al arrancar: uno nuevo, para ver el montaje cuando vuelva
                        print(tr("DNS watch: its directory is not mounted yet; starting again to see it when it is "
                                 "back"), flush=True)
                        return 0
            if time.monotonic() - last_dog >= WATCHDOG_EVERY_S:
                last_dog = time.monotonic()
                gate._sd_notify("WATCHDOG=1")
                vitals.trim_malloc(up=last_dog - since)   # lo que dejan libre los módulos que se cargan ya en marcha
            if w.new_code():
                w.restart = w.restart or "code"
                print(tr("DNS watch: new Arx or Python code installed; restarting while the guard watches DNS"), flush=True)
                return 0
    finally:   # salir por la parada lo hace `leaving`, desde el hilo que la decide
        ho.close()
        if not handed[0]:
            w._drain_answers()
            w.close()
            w.persist(force=True)


# ── lo que lee el guardián ───────────────────────────────────────────────────
_cache: dict = {"at": float("-inf"), "sig": None, "data": None}


def _path():
    return config.state_dir() / STORE


def stretch(raw: dict, beaten: float | None) -> dict:
    """Lo guardado por el vigía, al día con su último latido (config.beat): si escuchaba, seguía escuchando entonces."""
    from arx.modules import dnstunnel
    if beaten is None or not isinstance(raw, dict) or raw.get("listening") is not True:
        return raw
    if isinstance(raw.get("at"), (int, float)):
        raw["at"] = max(raw["at"], beaten)
    return dnstunnel.stretch(raw, beaten)


def store(force: bool = False) -> dict | None:
    """Lo último que guardó el vigía (validado), releído si cambió y como mucho cada READ_EVERY_S. None si no hay."""
    mono = time.monotonic()
    c = _cache
    if not force and 0 <= mono - c["at"] < READ_EVERY_S:
        return c["data"]
    c["at"] = mono
    path = _path()
    try:
        st = os.stat(path)
    except OSError:
        c.update(sig=None, data=None)
        return None
    sig = (st.st_ino, st.st_mtime_ns, st.st_size)
    if sig == c["sig"]:
        return c["data"]
    c["sig"] = sig
    beaten = config.beaten(path)
    c["data"] = parse(stretch(config.read_json(path, {}) or {}, beaten))
    return c["data"]


def parse(raw: dict, boot: str | None = None, now: float | None = None) -> dict | None:
    """Lo guardado, con tipos comprobados. Los tramos y las conexiones de antes solo si son de este arranque; nada con
    una hora posterior a ahora (ni a cuando se escribió)."""
    from arx.modules import selfnet
    if not isinstance(raw, dict) or raw.get("v") != FORMAT:
        return None
    boot = boot_id() if boot is None else boot
    now = time.time() if now is None else now
    same = bool(boot) and raw.get("boot") == boot
    at = raw.get("at") if isinstance(raw.get("at"), (int, float)) else None
    if at is not None and at > now + FUTURE_S:
        at, same = None, False   # escrito «en el futuro»: no dice nada de ahora
    limit = min(now, at if at is not None else now) + FUTURE_S
    res = {}
    for ip, v in (raw.get("resolved") or {}).items() if isinstance(raw.get("resolved"), dict) else ():
        if isinstance(v, list) and len(v) == 2 and isinstance(v[1], (int, float)) and selfnet.canon(ip) == ip \
                and v[1] <= limit:
            res[ip] = (str(v[0])[:253], float(v[1]))
    spans = []
    if same:
        for x in raw.get("coverage") or () if isinstance(raw.get("coverage"), list) else ():
            if isinstance(x, list) and len(x) == 2 and all(isinstance(v, (int, float)) for v in x) \
                    and x[0] <= x[1] <= limit:
                spans.append((float(x[0]), float(x[1])))
    before_at = raw.get("before_at") if same and isinstance(raw.get("before_at"), (int, float)) \
        and raw["before_at"] <= limit else None
    before = frozenset(c for c in raw.get("before") or () if isinstance(c, int)) \
        if before_at is not None and isinstance(raw.get("before"), list) else frozenset()
    return {"same_boot": same, "at": at, "listening": bool(raw.get("listening")) and same,
            "bound": bool(raw.get("bound")), "rule": bool(raw.get("rule")), "error": raw.get("error"),
            "spans": spans, "resolved": res, "before_at": before_at, "before": before,
            "net_up": raw.get("net_up") if isinstance(raw.get("net_up"), bool) else None,
            "boot_s": raw.get("boot_s") if same and isinstance(raw.get("boot_s"), (int, float)) else None,
            "refused": raw.get("refused") if isinstance(raw.get("refused"), int) else 0,
            "refused_at": raw.get("refused_at") if isinstance(raw.get("refused_at"), (int, float)) else None,
            "unheard": raw.get("unheard") if isinstance(raw.get("unheard"), int) else 0,
            "unheard_at": raw.get("unheard_at") if isinstance(raw.get("unheard_at"), (int, float)) else None,
            "started": raw.get("started") if isinstance(raw.get("started"), (int, float)) else None,
            "answers": raw.get("answers") if isinstance(raw.get("answers"), int) else 0,
            "restart": raw.get("restart"), "pid": raw.get("pid"), "code": raw.get("code"),
            "new_code_since": raw.get("new_code_since") if isinstance(raw.get("new_code_since"), (int, float))
            else None,
            "silenced": raw.get("silenced") if isinstance(raw.get("silenced"), dict) else None}


def live(data: dict | None, now: float | None = None) -> bool:
    """¿Escucha ahora (de este arranque, con la regla y el grupo, y lo guardado es reciente)?"""
    now = time.time() if now is None else now
    # lo escrito un instante después de tomar `now` (el fichero cambia mientras se pregunta) también es de ahora
    return bool(data and data["listening"] and data["at"] is not None and -FUTURE_S <= now - data["at"] <= LIVE_S)


def spans(now: float | None = None) -> list[tuple[float, float]]:
    data = store()
    return list(data["spans"]) if data else []


def resolved_at(ip: str, now: float | None = None) -> float | None:
    """Cuándo vio el vigía esa IP en una respuesta (en plazo), o None."""
    from arx.modules import dnstunnel
    data = store()
    hit = data["resolved"].get(ip) if data else None
    now = time.time() if now is None else now
    return hit[1] if hit and -FUTURE_S <= now - hit[1] <= dnstunnel.RESOLVED_TTL_S else None


def domain_of(ip: str, now: float | None = None) -> str | None:
    from arx.modules import dnstunnel
    data = store()
    hit = data["resolved"].get(ip) if data else None
    now = time.time() if now is None else now
    return hit[0] if hit and -FUTURE_S <= now - hit[1] <= dnstunnel.RESOLVED_TTL_S else None


def before() -> tuple[float, frozenset] | None:
    """(cuándo, cookies) de las conexiones TCP que ya existían cuando el vigía empezó a escuchar en este arranque, antes
    de que hubiera red. Una conexión que no está ahí se abrió después de ese momento."""
    data = store()
    if not data or data["before_at"] is None:
        return None
    return data["before_at"], data["before"]


_told: dict = {"refused": None}
_unheard: dict = {"n": 0, "waits": 0}   # las negadas sin gate de las que ya se decidió, y los barridos esperando saberlo
UNHEARD_WAITS = 3
TOLD_FILE = statefile.lookup("dns-told.json")


def _recall() -> None:
    """Lo que ya decidió el guardián anterior de las paradas negadas en este arranque: al reiniciarse no se vuelven a
    contar ni a juzgar. Lo que no se pueda dar por bueno, o sea de otro arranque, se juzga de nuevo."""
    _told["refused"] = 0
    d = TOLD_FILE.read({})
    boot = boot_id()
    if not isinstance(d, dict) or not boot or d.get("boot") != boot:
        return
    refused, unheard = d.get("refused"), d.get("unheard")
    if all(type(n) is int and n >= 0 for n in (refused, unheard)):
        _told["refused"] = refused
        _unheard.update(n=unheard, waits=0)


def _remember() -> None:
    """Lo decidido, para el guardián siguiente."""
    boot = boot_id()
    if boot:
        TOLD_FILE.write({"boot": boot, "refused": _told["refused"], "unheard": _unheard["n"]}, soft=True)


def _in_a_window(data: dict) -> int | None:
    """Cuántas de las paradas negadas desde la última vez lo fueron sin gate a quien preguntar y dentro de la ventana de
    una cuenta: esas las pidió quien la abrió. None: aún no se sabe (el gate está volviendo), como mucho UNHEARD_WAITS
    barridos."""
    n, at = data.get("unheard") or 0, data.get("unheard_at")
    new = n - _unheard["n"] if n >= _unheard["n"] else n
    if new <= 0 or at is None:
        _unheard.update(n=n, waits=0)
        return 0
    from arx.modules import selfprotect
    known = selfprotect.window_while_silent(at)
    if known is None and _unheard["waits"] < UNHEARD_WAITS:
        _unheard["waits"] += 1
        return None
    _unheard.update(n=n, waits=0)
    return new if known else 0


def sealed() -> bool:
    """¿Lo instaló Arx? Su unidad está en lo que Arx selló de sí mismo (self.json), que solo cambia Arx al instalarlo
    (arx service install, la actualización del paquete) o al quitarlo."""
    from arx import config
    d = config.existing_state_dir()   # solo se mira: sin crear el directorio de estado
    if d is None:
        return False
    try:
        return UNIT_PATH in (config.read_json(d / "self.json", {}) or {})
    except (OSError, ValueError, TypeError):
        return False


def present() -> bool:
    """¿Está el vigía en este host según el disco? Su unidad, o lo que selló Arx al instalarlo."""
    return os.path.exists(UNIT_PATH) or sealed()


def installed(ask: bool = True) -> bool:
    """¿Hay vigía del DNS en este host? Su unidad, lo que selló Arx al instalarlo o el estado sellado del gate, que lo
    recuerda desde que lo vio instalado hasta una retirada de Arx con su permiso: mientras uno lo diga, sigue en la
    identidad, en el barrido y en los drop-ins de la autoprotección. En el gate se mira su memoria; fuera, con `ask`, se
    le pregunta."""
    if present():
        return True
    from arx.modules import selfprotect
    known = selfprotect._dns_known.get("gate")
    if known is not None:
        return bool(known)
    if not ask:
        return False
    st = selfprotect.ask_gate({"op": "status"}, timeout=1.5) or {}
    return bool(st.get("dnsearly"))


HEAL_EVERY_S = 60.0
_healed: dict = {"at": float("-inf")}


def heal_failed(now: float | None = None, run=None) -> bool:
    """En el guardián: la unidad del vigía «failed» con su proceso aún vivo en su cgroup (negó una parada que systemd no
    pudo forzar): reset-failed y start, y la instancia nueva toma el relevo de la vieja (Handover). Como mucho una vez
    por HEAL_EVERY_S. True si lo intentó."""
    from arx import runcmd
    from arx.modules import selfprotect
    now = time.monotonic() if now is None else now
    if now - _healed["at"] < HEAL_EVERY_S:
        return False
    try:
        state = str(selfprotect._systemd_show(UNIT, ("ActiveState",)).get("ActiveState") or "")
        alive = state == "failed" and bool(selfprotect._cgroup_members(UNIT))
    except Exception as _err:  # noqa: BLE001 - sin poder saberlo, nada
        vitals.swallowed("dnsearly.heal_failed", _err)
        return False
    if not alive:
        return False
    _healed["at"] = now
    run = run or runcmd.run
    for args in (["systemctl", "reset-failed", UNIT], ["systemctl", "start", "--no-block", UNIT]):
        try:
            run(args, capture_output=True, timeout=20)
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("dnsearly.heal_failed", _err)
    return True


def findings(now: float | None = None) -> list[dict]:
    """Para el guardián: alguien intentó parar el vigía sin una cuenta, el vigía instalado no se mueve, o falta su
    unidad."""
    live, now = now is None, time.time() if now is None else now
    if not installed():
        return []
    from arx.modules import service
    if not os.path.exists(UNIT_PATH):
        if not os.path.exists(service.UNIT_PATH):   # Arx ya no está instalado: nada que echar en falta
            return []
        return [{"sev": "high", "kind": "self_tamper",
                 "detail": tr("the unit of Arx's DNS watch is missing ({path}): Arx installed it", path=UNIT_PATH),
                 "why": tr("without it the DNS watch does not start at the next boot; to put it back:  sudo arx service "
                           "refresh-maintenance"),
                 "fp_key": f"self_tamper|dnsearly|unit|{int(now) // 3600}"}]
    heal_failed(now)
    data = store()
    if live:
        now = time.time()       # después de leerlo: lo que el vigía acaba de escribir no es del futuro
    out = []
    refused = data["refused"] if data and data["same_boot"] else 0
    if _told["refused"] is None:
        _recall()
    seen = _told["refused"]
    asked = _in_a_window(data) if refused > seen else 0
    if asked is not None:
        _told["refused"] = refused
        if refused != seen:
            _remember()
        seen += asked
    if asked is not None and refused > seen:
        out.append({"sev": "high", "kind": "self_tamper",
                    "detail": tr("someone tried to stop Arx's DNS watch without an Arx account ({n} time(s)): it keeps "
                                 "listening", n=refused - seen),
                    "why": tr("stopping what Arx watches is what an intruder does first; to stop it on purpose: arx "
                              "protect unlock (with an account)"),
                    "fp_key": f"self_tamper|dnsearly|{refused}"})
    at = data["at"] if data and data["same_boot"] else None
    if at is None or not 0 <= now - at <= DOWN_S:   # C2-3: un latido «del futuro» no lo calla
        from arx.modules import selfprotect
        st = selfprotect.ask_gate({"op": "status"}, timeout=1.5) or {}
        if not (st.get("unlocked_until") and float(st["unlocked_until"]) > now):
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's DNS watch ({unit}) has not written anything for {age}", unit=UNIT,
                                     age=tr("this boot") if at is None else f"{int(now - at)} s"),
                        "why": tr("it is what lets Arx judge a connection opened at boot with the DNS answers of that "
                                  "moment"),
                        "fp_key": f"self_tamper|dnsearly|down|{int(now) // 3600}"})
    return out


# ── la unidad ────────────────────────────────────────────────────────────────
def unit_text(exec_start: str) -> str:
    return f"""[Unit]
Description=Arx DNS watch - the DNS answers this host receives, from boot
DefaultDependencies=no
After=local-fs.target arx-firewall.service
# Before the network comes up (and before the guard): every DNS answer of this boot is seen.
Before=network-pre.target cloud-init-local.service arx.service shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
# Not ordered after the mounts of its state directory: one that waits for the network (a network mount) would make a
# cycle with network-pre.target. Its directories are the ones the gate publishes once it starts (after those mounts):
# until then it listens and keeps what it would write in memory; if the gate's are not the ones it sees (a mount that
# arrived after it started), it starts again to see them.
StartLimitIntervalSec=300
StartLimitBurst=30

[Service]
Type=notify
NotifyAccess=main
# In Arx's own slice: what is done to system.slice does not reach it.
Slice=arx.slice
ExecStart={exec_start} service dns-watch
Restart=always
RestartSec=2
# It starts before the network, and a slow start never holds the boot for long: after 15 s it says it is ready and
# finishes loading. This limit is only for one that hangs: a slow or busy host is never cut short and started over.
TimeoutStartSec=90
WatchdogSec=60s
TimeoutStopSec=10s
OOMScoreAdjust=-900
# Room for two while one hands over to the other (the new one starts before the old one leaves).
MemoryHigh=192M
MemoryMax=256M
TasksMax=8
# It listens to netlink and writes its own state file; nothing else.
ProtectSystem=strict
ReadWritePaths=/var/lib/arx
ProtectHome=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
NoNewPrivileges=yes
RestrictAddressFamilies=AF_NETLINK AF_UNIX
IPAddressDeny=any
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_NET_ADMIN
UMask=0077

[Install]
WantedBy=sysinit.target
"""


def install_unit(exec_start: str, start: bool = True) -> bool:
    """Escribe (y sella) la unidad si falta o cambió; con `start`, la habilita y la arranca (con su regla ya puesta).
    Solo root con systemd. Un fallo aquí nunca impide lo demás."""
    from arx.modules import service
    if not (service._systemd_available() and service._is_root()):
        return False
    text = unit_text(exec_start)
    try:
        current = textread(UNIT_PATH)
    except OSError:
        current = None
    try:
        if current != text:
            done, failed = service.place_units({UNIT_PATH: text})
            if failed:
                service.say_not_written(failed)
                return False
            service._seal_extra(done, add=True)
        if start:
            try:
                ensure_rules()
            except Exception:  # noqa: BLE001 - sin la regla, el vigía espera a que la ponga el guardián
                pass
            service.systemctl("daemon-reload", check=False)
            service.systemctl("enable", "--now", UNIT, check=False)
        return True
    except OSError:
        return False
