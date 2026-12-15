"""Arx · procsig — señales a UN proceso, no a un número de pid.

`os.kill(pid, sig)` manda la señal a quien tenga ese número AHORA. Entre el momento en que Arx decide («este pid es el
dropper») y el momento en que envía, el proceso puede haber muerto y el kernel haber dado el número a otro: la
suspensión o la muerte caen en un proceso inocente. Una comprobación de identidad justo antes no cierra la ventana:
solo la estrecha.

Un pidfd sí la cierra. Es un descriptor que se refiere a ESE proceso: si muere, enviarle una señal falla con ESRCH y
nunca llega a quien reutilice el número. El orden importa:

  1. `pidfd_open(pid)`: el descriptor es del proceso que tiene el número ahora (o de ninguno, si ya no existe);
  2. la identidad se comprueba DESPUÉS, por /proc, con lo que el llamador sabe del proceso (su nacimiento, su ejecutable,
     su cuenta): si el número ya era de otro proceso al abrir, esta comprobación lo ve;
  3. se comprueba que el proceso del pidfd sigue sin haberse recogido: si lo está, el número no se pudo reutilizar
     entre el 1 y el 2, y la identidad leída en el 2 es la del proceso del descriptor.

Desde ahí, cada señal por el pidfd va a ese proceso o a ninguno. Una suspensión y una muerte seguidas (SIGSTOP y SIGKILL)
usan el mismo descriptor: no pueden caer en dos procesos distintos.

Sin pidfd (kernel anterior a 5.3, un Python compilado sin él, un seccomp que lo niega, sin descriptores libres, o
`ARX_PIDFD=0`) el respaldo es explícito: se comprueba la identidad al abrir y OTRA VEZ justo antes de cada señal, que
sale por pid. La ventana queda reducida a esos microsegundos pero no cerrada, y `Proc.mode` y `status()` lo dicen.
"""
from __future__ import annotations

import errno
import os
import signal

_unsupported: dict = {"reason": None}  # ENOSYS se recuerda: no se vuelve a llamar a lo que el kernel no tiene


def status() -> dict:
    """{'mode': 'pidfd'|'kill', 'reason': por qué no hay pidfd (vacío si lo hay)}."""
    if os.environ.get("ARX_PIDFD") == "0":
        return {"mode": "kill", "reason": "ARX_PIDFD=0"}
    if not (hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal")):
        return {"mode": "kill", "reason": "this Python or OS has no pidfd"}
    if _unsupported["reason"]:
        return {"mode": "kill", "reason": _unsupported["reason"]}
    return {"mode": "pidfd", "reason": ""}


# ── identidad: lo que se sabe de un proceso por su número ────────────────────
def birth_of(pid: int) -> int | None:
    """El instante en que arrancó (campo 22 de /proc/<pid>/stat): un número reutilizado lo cambia."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return int(f.read().rpartition(b")")[2].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def exe_of(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        pass
    # 0.1.2 (contención-acciones): un proceso cuyo hilo principal terminó (pthread_exit) ya no tiene /proc/<pid>/exe
    # legible, pero sus hilos vivos sí: su programa es el de ellos
    try:
        tids = sorted(int(t) for t in os.listdir(f"/proc/{pid}/task") if t.isdigit() and int(t) != pid)
    except (OSError, ValueError):
        return None
    for tid in tids[:64]:
        try:
            return os.readlink(f"/proc/{pid}/task/{tid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
    return None


def uid_of(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def matches(pid: int, birth: int | None = None, exe: str | None = None, uid: int | None = None) -> bool:
    """¿El proceso que tiene ese número ahora es el que el llamador conoce? Solo cuenta lo que se da."""
    return ((birth is None or birth_of(pid) == birth) and (exe is None or exe_of(pid) == exe)
            and (uid is None or uid_of(pid) == uid))


# ── el proceso ────────────────────────────────────────────────────────────────
class Proc:
    """Un proceso verificado al que se le pueden mandar señales. Hay que cerrarlo (`with` o `close()`)."""

    def __init__(self, pid: int, fd: int | None, identity: dict, reason: str = ""):
        self.pid, self.fd, self.identity, self.reason = pid, fd, identity, reason

    @property
    def mode(self) -> str:
        return "pidfd" if self.fd is not None else "kill"

    def send(self, sig: int) -> bool:
        """True si la señal salió hacia ese proceso. False si ya no existe, o (sin pidfd) ya no es el verificado, o no hay
        permiso: nunca llega a otro."""
        if self.fd is not None:
            try:
                signal.pidfd_send_signal(self.fd, sig)
                return True
            except OSError:
                return False
        if not matches(self.pid, **self.identity):
            return False
        try:
            os.kill(self.pid, sig)
            return True
        except OSError:
            return False

    def close(self) -> None:
        fd, self.fd = self.fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def __enter__(self) -> "Proc":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _unreaped(fd: int) -> bool:
    """¿El proceso del pidfd sigue sin recogerse? (Una señal 0 a uno recogido da ESRCH; a un zombi, nada: es inofensivo.)"""
    try:
        signal.pidfd_send_signal(fd, 0)
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return True  # existe pero no es nuestro (EPERM): no es la pregunta


def acquire(pid: int, birth: int | None = None, exe: str | None = None, uid: int | None = None) -> Proc | None:
    """El proceso `pid` si es el que se describe (nacimiento, ejecutable y/o cuenta; lo que no se da no se comprueba, pero
    ha de darse al menos una cosa: falla cerrado); None si ya no existe o es otro. Nunca el 1 ni algo que no sea un pid."""
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1:
        return None
    identity = {k: v for k, v in (("birth", birth), ("exe", exe), ("uid", uid)) if v is not None}
    if not identity:
        return None  # un pid pelado no se señala: sin pidfd no habría nada que comprobar, y con él, nada que decir de a quién
    st = status()
    fd, reason = None, st["reason"]
    if st["mode"] == "pidfd":
        try:
            fd = os.pidfd_open(pid)
        except ProcessLookupError:
            return None
        except OSError as e:
            if e.errno == errno.ENOSYS:
                _unsupported["reason"] = "the kernel has no pidfd_open (it needs Linux 5.3)"
            reason = f"pidfd_open failed: {os.strerror(e.errno or 0)}" if e.errno != errno.ENOSYS else \
                _unsupported["reason"]
    if fd is None:  # sin pidfd: la identidad ahora, y otra vez antes de cada señal (`Proc.send`)
        return Proc(pid, None, identity, reason) if matches(pid, **identity) else None
    try:  # con él: primero el descriptor, después la identidad, y que el proceso siga sin recogerse
        ok = matches(pid, **identity) and _unreaped(fd)
    except BaseException:
        os.close(fd)
        raise
    if not ok:
        os.close(fd)
        return None
    return Proc(pid, fd, identity)


def send(pid: int, sig: int, birth: int | None = None, exe: str | None = None, uid: int | None = None) -> bool:
    """Una señal a ese proceso y nada más (abre, manda y cierra). False si ya no existe, es otro o no hay permiso."""
    proc = acquire(pid, birth=birth, exe=exe, uid=uid)
    if proc is None:
        return False
    try:
        return proc.send(sig)
    finally:
        proc.close()
