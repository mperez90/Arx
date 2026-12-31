"""Un TPM 2.0 de verdad para las pruebas: swtpm en modo socket (si está instalado), con arx.tpmseal hablándole por su
canal de datos TCP en vez de /dev/tpmrm0. Su NVRAM vive en un directorio propio: reiniciarlo es un Startup(CLEAR)
sobre la misma NVRAM, como un reinicio del servidor."""
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from arx import tpmseal

SWTPM = shutil.which("swtpm")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def launch(args) -> subprocess.Popen:
    """swtpm atado a esta prueba: su padre es un sh que lo cierra en cuanto se corta su entrada, también si a la prueba la
    matan sin pasar por stop(). Con stop(), lo mismo."""
    return subprocess.Popen(["/bin/sh", "-c", '"$@" </dev/null >/dev/null 2>&1 & p=$!; read _; kill -9 "$p"; wait "$p"',
                             "swtpm", SWTPM, *args], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def finish(proc) -> None:
    """Lo cierra y espera. Con SIGKILL: mientras se cierra una conexión, con SIGTERM a veces no termina; lo que escribe en
    su NVRAM lo deja en el disco antes de contestar a la orden."""
    proc.stdin.close()
    proc.wait(20)


class SwTPM:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="arx-swtpm-")
        self.proc = None
        self.port = None

    def start(self):
        for _ in range(4):      # otro programa puede quedarse con el puerto entre elegirlo y usarlo: se elige otro
            if self._up():
                return
            self.stop()
        raise RuntimeError("swtpm did not start")

    def _up(self) -> bool:
        self.port = _free_port()
        ctrl = _free_port()
        self.proc = launch(
            ["socket", "--tpm2", "--tpmstate", f"dir={self.dir}",
             "--server", f"type=tcp,port={self.port},bindaddr=127.0.0.1",
             "--ctrl", f"type=tcp,port={ctrl},bindaddr=127.0.0.1", "--flags", "not-need-init,startup-clear"])
        end = time.monotonic() + 10
        while time.monotonic() < end:          # listo cuando contesta a un comando entero (TPM2_ReadClock)
            time.sleep(0.1)
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=2) as c:
                    c.sendall(struct.pack(">HII", tpmseal.TPM_ST_NO_SESSIONS, 10, tpmseal.CC_READ_CLOCK))
                    if len(c.recv(64)) >= 10:
                        return True
            except OSError:
                pass
        return False

    def stop(self):
        if self.proc is not None:
            finish(self.proc)
            self.proc = None

    def restart(self):
        """El servidor reiniciado: el TPM arranca otra vez (Startup CLEAR) con la misma NVRAM."""
        self.stop()
        self.start()

    def close(self):
        self.stop()
        shutil.rmtree(self.dir, ignore_errors=True)


def _transport(tpm: SwTPM):
    def enter(self):
        for left in (3, 2, 1, 0):           # swtpm atiende una conexión cada vez: la siguiente puede llegar cortada
            try:
                self.sock = socket.create_connection(("127.0.0.1", tpm.port), timeout=10)
                break
            except ConnectionResetError:
                if not left:
                    raise
                time.sleep(0.05)
        self.fd = 0
        return self

    def raw(self, cmd):
        self.sock.sendall(cmd)
        head = b""
        while len(head) < 10:
            got = self.sock.recv(10 - len(head))
            if not got:
                raise OSError("swtpm closed")
            head += got
        size = struct.unpack(">I", head[2:6])[0]
        body = b""
        while len(body) < size - 10:
            body += self.sock.recv(size - 10 - len(body))
        return head + body

    def leave(self, *exc):
        for h in reversed(self.loaded):
            try:
                self.flush(h)
            except (OSError, tpmseal.TPMError):
                pass
        self.sock.close()
        self.fd = -1
    return enter, raw, leave


@unittest.skipUnless(SWTPM, "sin swtpm")
class WithSwTPM(unittest.TestCase):
    """Cada prueba con su propio TPM (NVRAM vacía)."""

    def setUp(self):
        super().setUp()
        self.tpm = SwTPM()
        self.tpm.start()
        self.addCleanup(self.tpm.close)
        enter, raw, leave = _transport(self.tpm)
        for p in (mock.patch.object(tpmseal._Tpm, "__enter__", enter),
                  mock.patch.object(tpmseal._Tpm, "_raw", raw),
                  mock.patch.object(tpmseal._Tpm, "__exit__", leave),
                  mock.patch.object(tpmseal, "_device", lambda: "swtpm"),
                  mock.patch.object(tpmseal, "available", lambda: True)):
            p.start()
            self.addCleanup(p.stop)

    def pcr7_extend(self):
        with tpmseal._Tpm("swtpm") as t:
            t.run(0x182, [7], struct.pack(">IH", 1, tpmseal.TPM_ALG_SHA256) + b"\x01" * 32, pw=True)

    def redefine(self, attrs=None, value=None):
        """Lo que haría root con la autoridad del dueño: quitar el índice y poner otro en el mismo número."""
        with tpmseal._Tpm("swtpm") as t:
            if tpmseal._half_readpublic(t) is not None:
                t.run(tpmseal.CC_NV_UNDEFINE, [tpmseal.TPM_RH_OWNER, tpmseal.HALF_INDEX], b"", pw=True)
            a = tpmseal.HALF_ATTRS if attrs is None else attrs
            pub = struct.pack(">IHI", tpmseal.HALF_INDEX, tpmseal.TPM_ALG_SHA256, a) + tpmseal._b2(b"") + \
                struct.pack(">H", tpmseal.HALF_SIZE)
            t.run(tpmseal.CC_NV_DEFINE, [tpmseal.TPM_RH_OWNER], tpmseal._b2(b"") + tpmseal._b2(pub), pw=True)
            t.run(tpmseal.CC_NV_WRITE, [tpmseal.TPM_RH_OWNER, tpmseal.HALF_INDEX],
                  tpmseal._b2(value or os.urandom(32)) + struct.pack(">H", 0), pw=True)
            if attrs is None:                       # los mismos atributos: también cerrado para escribir
                t.run(tpmseal.CC_NV_WRITELOCK, [tpmseal.TPM_RH_OWNER, tpmseal.HALF_INDEX], b"", pw=True)


def _flush(tpm):
    """Lo que un proceso cortado dejó cargado en el TPM (en Linux lo suelta /dev/tpmrm0 al cerrarse)."""
    import struct

    from arx import tpmseal
    with tpmseal._Tpm("swtpm") as t:
        for kind in (0x02, 0x03, 0x80):                                # sesiones cargadas y guardadas, y objetos
            out = t._raw(struct.pack(">HIIIII", 0x8001, 22, 0x17A, 1, kind << 24, 64))
            n = struct.unpack(">I", out[15:19])[0]
            for h in struct.unpack(f">{n}I", out[19:19 + 4 * n]):
                t._raw(struct.pack(">HIII", 0x8001, 14, 0x165, h))
