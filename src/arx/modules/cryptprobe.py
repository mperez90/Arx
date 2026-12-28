"""0.1.3 · qué respondió la biblioteca de contraseñas (libcrypt), para el libro de accesos (accessbook).

Quien comprueba una contraseña local (pam_unix, su ayudante unix_chkpwd, o sshd sin PAM) llama a crypt() y compara lo que
devuelve con el campo de shadow. Una sonda de vuelta en esas funciones deja, por cada llamada de un proceso de root, un
resumen de 64 bits con clave de lo devuelto, quién llamó (su pid, el de su padre y el de su abuelo) y cuándo.

Lo devuelto no sale del núcleo: el programa lo resume en su pila y no lo copia a ningún mapa. La clave del resumen se
sortea en cada carga y solo sirve para comparar: el guardián resume con ella el campo de shadow de la cuenta que entró y
mira si ese valor está entre los de esa conexión. Ni la contraseña ni el campo se guardan, se escriben ni se dicen.

Donde no se puede poner (sin BTF, sin libcrypt, o en un núcleo donde la sonda de vuelta podría parar a un proceso), no se
pone y el estado dice por qué."""
from __future__ import annotations

import ctypes
import glob
import os
import platform
import secrets
import struct
import subprocess
import sys
import time

from arx import config, runcmd
from arx.i18n import tr

FUNCTIONS = ("crypt", "crypt_r", "crypt_rn", "crypt_ra")   # todas devuelven el texto: libxcrypt y glibc
LIB_GLOBS = tuple(f"{d}/{n}" for d in ("/lib64", "/usr/lib64", "/lib", "/usr/lib", "/lib/*-linux-gnu*",
                                       "/usr/lib/*-linux-gnu*") for n in ("libcrypt.so.1*", "libcrypt.so.2*"))
MAX_LIBS = 4
MAX_HOOKED = 8            # con las que un paquete ya cambió: un proceso de antes las sigue usando
TEXT_MAX = 128            # el más largo de los conocidos (sha512 con «rounds=») cabe
WORDS = TEXT_MAX // 8
KEY_SIZE, VAL_SIZE = 16, 16   # {resumen u64, tgid u32, 0} → {boot_ns u64, padre u32, abuelo u32}
MAP_MAX = 4096
KEEP_S, RESCAN_S, RETRY_S = 600.0, 600.0, 600.0
HELPER_PROBE_READ_USER_STR, HELPER_KTIME_BOOT = 114, 125
STATE = "cryptprobe.json"
MASK = (1 << 64) - 1

WHY = {
    "starting": lambda a: tr("not started yet"),
    "arch": lambda a: tr("this processor is not supported"),
    "nolib": lambda a: tr("the system password library (libcrypt) was not found"),
    "nobtf": lambda a: tr("this kernel does not publish its data types (BTF)"),
    "nouprobe": lambda a: tr("this kernel does not offer user probes"),
    "shstk": lambda a: tr("in this kernel a return probe could stop a program that uses a shadow stack"),
    "seccomp": lambda a: tr(
        "in this kernel ({kernel}) a return probe could stop a program with a system call filter", kernel=a.get("kernel")),
    "untested": lambda a: tr(
        "it could not be checked that the probe is safe in this kernel ({kernel})", kernel=a.get("kernel")),
    "attach": lambda a: tr("the kernel did not accept it: {error}", error=a.get("error")),
    "selftest": lambda a: tr("its own check did not see the answer it was waiting for"),
    "notneeded": lambda a: tr("sshd does not accept passwords"),
}

_live: dict = {"map": None, "lost": None, "prog": None, "hooks": {}, "seeds": None, "why": "starting", "args": {},
               "untested": False, "sites": frozenset(), "next": 0.0, "scan": 0.0, "libs": [], "stored": None, "dropped": 0.0}

# Llama a la función una vez, con una contraseña y una sal de prueba. Con un número de llamada al sistema, pone antes un
# filtro que no la deja hacer. Lo que imprime es el resultado de esa prueba, no de ninguna cuenta.
CHILD = r"""
import ctypes, os, struct, sys
try:
    f = ctypes.CDLL(sys.argv[1]).crypt
except (OSError, AttributeError):
    sys.exit(2)
f.restype, f.argtypes = ctypes.c_char_p, [ctypes.c_char_p, ctypes.c_char_p]
nr = int(sys.argv[2])
if nr:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    code = [(0x20, 0, 0, 0), (0x15, 0, 1, nr), (0x06, 0, 0, 0x80000000), (0x06, 0, 0, 0x7FFF0000)]
    filt = ctypes.create_string_buffer(b"".join(struct.pack("<HBBI", *c) for c in code))
    prog = ctypes.create_string_buffer(struct.pack("<H6xQ", len(code), ctypes.addressof(filt)))
    if libc.prctl(38, 1, 0, 0, 0) != 0 or libc.prctl(22, 2, ctypes.addressof(prog), 0, 0) != 0:
        sys.exit(3)
r = f(sys.argv[3].encode(), b"$5$rounds=1000$" + sys.argv[3].encode()[:16])
sys.stdout.write("ok %d %s\n" % (os.getpid(), (r or b"").decode("latin-1")))
"""


# --- el resumen ---

def new_seeds() -> list[int]:
    """El valor de partida y un multiplicador impar por palabra."""
    return [secrets.randbits(64)] + [secrets.randbits(64) | 1 for _ in range(WORDS)]


def digest(text: bytes, seeds: list[int]) -> int:
    """El mismo cálculo que hace el programa: hasta TEXT_MAX-1 bytes, y ceros detrás."""
    buf = text[:TEXT_MAX - 1].ljust(TEXT_MAX, b"\0")
    h = seeds[0]
    for i, w in enumerate(struct.unpack(f"<{WORDS}Q", buf)):
        h = ((h ^ w) * seeds[1 + i]) & MASK
        h ^= h >> 32
    return h


def program(map_fd: int, lost_fd: int, rc_off: int, off: dict, seeds: list[int]) -> bytes:
    """Al volver de crypt(), si llamó un proceso con uid 0: resumen + pid → cuándo, padre y abuelo. Pila: [-128, 0) el
    texto, que se resume antes de reutilizar su final para la clave y el valor del mapa."""
    from arx.modules import bpflsm as b
    from arx.modules import smbprobe as s
    text = -TEXT_MAX
    key, val, ptr = -16, -32, -40
    p = [b.mov_reg(6, 1), b.call(b.HELPER_UID_GID), b.lsh_imm(0, 32), ("jne_imm", 0, 0, "out"),
         b.ldx_dw(3, 6, rc_off), ("jeq_imm", 3, 0, "out")]
    p += [b.st_dw(10, text + 8 * i, 0) for i in range(WORDS)]
    p += [b.mov_reg(1, 10), b.add_imm(1, text), b.mov_imm(2, TEXT_MAX), b.call(HELPER_PROBE_READ_USER_STR),
          ("jgt_imm", 0, TEXT_MAX, "out"),          # un error es negativo: sin signo, enorme
          b.ld_imm64(7, seeds[0])]
    for i in range(WORDS):
        p += [b.ldx_dw(1, 10, text + 8 * i), b.insn(0xAF, 7, 1), b.ld_imm64(2, seeds[1 + i]), b.insn(0x2F, 7, 2),
              b.mov_reg(1, 7), b.rsh_imm(1, 32), b.insn(0xAF, 7, 1)]
    p += [b.st_dw(10, key + 8, 0), b.st_dw(10, val + 8, 0), b.st_dw(10, ptr, 0), b.stx_dw(10, 7, key),
          b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), b.stx_w(10, 0, key + 8),
          b.call(HELPER_KTIME_BOOT), b.stx_dw(10, 0, val),
          b.call(s.HELPER_CURRENT_TASK), b.mov_reg(3, 0)]
    for n in range(2):                              # el padre y el abuelo
        p += [("jeq_imm", 3, 0, "put"), b.add_imm(3, off["real_parent"]), b.mov_reg(1, 10), b.add_imm(1, ptr),
              b.mov_imm(2, 8), b.call(s.HELPER_PROBE_READ_KERNEL), ("jne_imm", 0, 0, "put"),
              b.ldx_dw(3, 10, ptr), ("jeq_imm", 3, 0, "put"), b.add_imm(3, off["tgid"]), b.mov_reg(1, 10),
              b.add_imm(1, val + 8 + 4 * n), b.mov_imm(2, 4), b.call(s.HELPER_PROBE_READ_KERNEL),
              b.ldx_dw(3, 10, ptr)]
    p += ["put", b.ld_map_fd(1, map_fd), b.mov_reg(2, 10), b.add_imm(2, key), b.mov_reg(3, 10),
          b.add_imm(3, val), b.mov_imm(4, 0), b.call(b.HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, "out"),
          b.st_dw(10, key, 0), b.ld_map_fd(1, lost_fd), b.mov_reg(2, 10), b.add_imm(2, key),   # no cupo: se cuenta
          b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0),
          "out", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(p)


# --- las bibliotecas ---

def libraries(globs=LIB_GLOBS, root_file=None) -> list[tuple[str, tuple[int, int]]]:
    """Las libcrypt del sistema (ruta real, (dispositivo, inodo)), una vez cada una. Solo ficheros de root."""
    from arx.modules import smbprobe
    root_file = root_file or smbprobe._root_file
    out: dict[tuple[int, int], str] = {}
    for g in globs:
        for p in sorted(glob.glob(g)):
            real = os.path.realpath(p)
            try:
                st = os.stat(real)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) not in out and root_file(real, st):
                out[(st.st_dev, st.st_ino)] = real
    return [(p, k) for k, p in out.items()][:MAX_LIBS]


def offsets(path: str) -> list[int]:
    from arx.modules import smbprobe
    return sorted({o for n in FUNCTIONS if (o := smbprobe.elf_symbol_offset(path, n)) is not None})


# --- ponerla ---

def _note(why: str | None, args: dict | None = None) -> None:
    _live["why"], _live["args"] = why, args or {}
    old = status()
    st = {**{k: old[k] for k in ("safe",) if k in old}, "active": why is None, "why": why, "args": args or {},
          "libs": sorted(h["path"] for h in _live["hooks"].values())}
    if st != old:
        try:
            config.write_json(config.state_dir() / STATE, st)
        except OSError:
            pass


def _fail(why: str, args: dict | None = None, now: float = 0.0) -> bool:
    close()
    _live["next"] = now + RETRY_S
    _note(why, args)
    return False


def close() -> None:
    fds = [fd for h in _live["hooks"].values() for fd in h["fds"]] + [_live[k] for k in ("prog", "map", "lost")]
    for fd in fds:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    _live.update(map=None, lost=None, prog=None, hooks={}, seeds=None, stored=None, dropped=0.0, untested=False,
                 sites=frozenset())


def stop(why: str = "notneeded") -> None:
    """Fuera (sshd ya no acepta contraseñas): sin sondas no hay coste."""
    if _live["map"] is not None or _live["why"] != why:
        close()
        _note(why)


def _child(path: str, nr: int, sample: str):
    """Lanza accesskeys.Late si a este barrido no le queda tiempo para esperarlo: no es un fallo de la sonda."""
    from arx.modules import accesskeys
    with accesskeys.asking("noprobe") as left:
        return runcmd.run([sys.executable, "-I", "-c", CHILD, path, str(nr), sample], timeout=left,
                          capture_output=True, text=True, check=False)


def _safe(path: str, off: int) -> tuple[str | None, dict]:
    """¿Puede la sonda parar a un proceso en este núcleo? (None, {}) si no; si puede o no se sabe, por qué. En x86 con
    6.11-6.13 la vuelta es una llamada al sistema que un filtro puede cortar: se prueba en una copia de la biblioteca."""
    import shutil
    import tempfile
    from arx.modules import smbprobe as s
    from arx.modules import treeops
    if s.risk(None):
        return "shstk", {}
    kernel = {"kernel": platform.release()}
    if platform.machine() != "x86_64" or not s.SHSTK_OK <= s._kernel() < s.SECCOMP_OK:
        return None, {}
    key = f"{s._boot_id()}|{platform.release()}"
    old = status().get("safe") or {}
    if old.get("key") == key:
        return (None, {}) if old.get("ok") else ("seccomp", kernel)
    fd, d = None, None
    try:
        d = tempfile.mkdtemp(prefix="cryptprobe-", dir=str(config.state_dir()))
        copy = os.path.join(d, "lib.so")
        shutil.copyfile(path, copy)
        fd = s._perf_open(copy, off)
        r = _child(copy, s.NR_URETPROBE, "arxselftest")
    except (OSError, subprocess.SubprocessError):
        return "untested", kernel
    finally:
        if fd is not None:
            os.close(fd)
        if d:
            treeops.rmtree(d, ignore_errors=True)
    if r.returncode != 0 and r.returncode not in s.KILLED:
        return "untested", kernel
    st = status()
    st["safe"] = {"key": key, "ok": r.returncode == 0}
    try:
        config.write_json(config.state_dir() / STATE, st)
    except OSError:
        pass
    return (None, {}) if r.returncode == 0 else ("seccomp", kernel)


def _hook(path: str, key: tuple[int, int]) -> None:
    """Las sondas de una biblioteca. Lanza OSError si alguna no entra: con una a medias, faltarían respuestas."""
    from arx.modules import smbprobe as s
    libc, fds, at = s._sys(), [], offsets(path)
    _live["sites"] = _live["sites"] | {(*key, off) for off in at}     # antes de ponerlas: quien mire la memoria ya las conoce
    try:
        for off in at:
            fd = s._perf_open(path, off)
            fds.append(fd)
            if libc.ioctl(ctypes.c_int(fd), ctypes.c_ulong(s.PERF_EVENT_IOC_SET_BPF), ctypes.c_int(_live["prog"])) < 0 \
                    or libc.ioctl(ctypes.c_int(fd), ctypes.c_ulong(s.PERF_EVENT_IOC_ENABLE), ctypes.c_int(0)) < 0:
                e = ctypes.get_errno()
                raise OSError(e, os.strerror(e))
    except BaseException:
        for fd in fds:
            os.close(fd)
        raise
    _live["hooks"][key] = {"path": path, "fds": fds, "since": boot_s()}


def own_site(key: tuple[int, int], at: int) -> bool:
    """¿Es de estas sondas la que hay en ese byte de esa biblioteca? (smbprobe.only_breakpoints)"""
    return (*key, at) in _live["sites"]


def boot_s() -> float:
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def _load() -> dict | None:
    """El programa y sus mapas. None si este núcleo no da los desplazamientos."""
    from arx.modules import bpflsm, selfprotect, smbprobe
    off = smbprobe.exe_offsets()
    if off is None:
        return None
    with selfprotect.creating_bpf():
        _live["seeds"] = new_seeds()
        _live["map"] = bpflsm.map_create(KEY_SIZE, VAL_SIZE, MAP_MAX, b"arx_crypt")
        _live["lost"] = bpflsm.map_create(4, 8, 1, b"arx_crypt_lost", kind=bpflsm.BPF_MAP_TYPE_ARRAY)
        code = program(_live["map"], _live["lost"], smbprobe.RC_OFF[platform.machine()], off, _live["seeds"])
        _live["prog"] = bpflsm.prog_load(code, 0, b"arx_crypt", 0, prog_type=smbprobe.BPF_PROG_TYPE_KPROBE,
                                         attach_type=0)[0]
    return off


def ensure(now: float | None = None) -> bool:
    """Puesta y al día: en cada barrido, una mirada a los inodos de las bibliotecas; si uno cambió, se pone también en el
    nuevo. False (y por qué, en el estado) si no se puede. Lanza accesskeys.Late si la prueba no cupo en este barrido:
    se hace en el siguiente."""
    from arx.modules import smbprobe
    now = time.monotonic() if now is None else now
    if _live["map"] is None and now < _live["next"]:
        return False
    if platform.machine() not in smbprobe.RC_OFF:
        return _fail("arch", now=now)
    if not os.path.isdir(smbprobe.UPROBE_PMU):
        return _fail("nouprobe", now=now)
    if not _live["libs"] or now >= _live["scan"] or any(_key(p) != k for p, k in _live["libs"]):
        _live["libs"] = [(p, k) for p, k in libraries() if offsets(p)]
        _live["scan"] = now + RESCAN_S
    libs = _live["libs"]
    if not libs:
        return _fail("nolib", now=now)
    fresh = [(p, k) for p, k in libs if k not in _live["hooks"]]
    if _live["map"] is not None and not fresh and not _live["untested"]:
        return True
    why, args = _safe(libs[0][0], offsets(libs[0][0])[0])
    if why:
        return _fail(why, args, now)
    try:
        if _live["map"] is None and _load() is None:
            return _fail("nobtf", now=now)
        for p, k in fresh:
            _hook(p, k)
    except Exception as e:  # noqa: BLE001 - sin la sonda, el libro cuenta esos accesos como sin comprobar
        return _fail("attach", {"error": f"{type(e).__name__}: {str(e)[:120]}"}, now)
    current = {k for _p, k in libs}
    past = [k for k in _live["hooks"] if k not in current]      # las de antes, para los procesos que aún las usan
    for k in past[:max(0, len(past) - (MAX_HOOKED - len(current)))]:
        for fd in _live["hooks"].pop(k)["fds"]:
            os.close(fd)
        _live["sites"] = frozenset(s for s in _live["sites"] if s[:2] != k)
    _live["untested"] = True
    try:
        works = self_test()
    except subprocess.TimeoutExpired:
        works = False
    if not works:
        return _fail("selftest", now=now)
    _live["untested"] = False
    _note(None)
    return True


def _key(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def self_test() -> bool:
    """Una llamada de verdad por biblioteca en uso: su respuesta tiene que estar en el mapa, con el pid de quien llamó.
    Lanza TimeoutExpired si no acabó a tiempo."""
    word = secrets.token_hex(8)
    for path, _k in _live["libs"]:
        try:
            r = _child(path, 0, word)
        except subprocess.TimeoutExpired:
            raise
        except (OSError, subprocess.SubprocessError):
            return False
        got = (r.stdout or "").split(" ", 2)
        if r.returncode != 0 or len(got) != 3 or got[0] != "ok":
            return False
        if not answered(got[2].strip().encode("latin-1"), {int(got[1])}, 0.0, answers()):
            return False
    return bool(_live["libs"])


# --- lo que se vio ---

def active() -> bool:
    return _live["map"] is not None and _live["why"] is None


def lost() -> int:
    """Respuestas que no cupieron desde que se cargó."""
    from arx.modules import bpflsm
    if _live["lost"] is None:
        return 0
    got = bpflsm.map_items(_live["lost"], 4, 8)
    return sum(struct.unpack("<Q", v)[0] for v in got.values())


def answers() -> list[tuple[int, float, frozenset]]:
    """[(resumen, segundos desde el arranque, {pid, padre, abuelo})]. Lanza OSError si no se pudo leer entero."""
    from arx.modules import bpflsm
    out = []
    for k, v in bpflsm.map_items(_live["map"], KEY_SIZE, VAL_SIZE, limit=2 * MAP_MAX, whole=True).items():
        dig, tgid = struct.unpack_from("<QI", k)
        at, ppid, gppid = struct.unpack("<QII", v)
        out.append((dig, at / 1e9, frozenset({tgid, ppid, gppid} - {0})))
    return out


def answered(field: bytes, pids: set[int] | None, since: float, got: list, until: float | None = None) -> bool:
    """¿Devolvió la biblioteca este campo a alguno de esos pid (None: a cualquiera) entre esos dos momentos?"""
    want = digest(field, _live["seeds"])
    return any(dig == want and at >= since and (until is None or at <= until) and (pids is None or pids & who)
               for dig, at, who in got)


def covered(since: float) -> bool:
    """¿Se ha visto todo lo que respondieron las bibliotecas en uso desde ese momento (segundos de arranque)?"""
    if not active() or since < _live["dropped"] or any(_key(p) != k for p, k in _live["libs"]):
        return False
    return all(k in _live["hooks"] and _live["hooks"][k]["since"] <= since for _p, k in _live["libs"])


def _wanted() -> tuple[float, set[int] | None]:
    """(desde cuándo vale, los resúmenes de lo que guarda /etc/shadow). None: no se pudo leer. Solo se vuelve a leer si
    el fichero o las semillas cambian."""
    from arx.modules import users
    then = boot_s()
    try:
        st = os.stat("/etc/shadow")
    except OSError:
        return then, None
    sign = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, tuple(_live["seeds"]))
    if _live["stored"] is None or _live["stored"][0] != sign:
        rows = users._open_lines("/etc/shadow")
        if rows is None:
            return then, None
        fields = {f[1] for f in (str(row).split(":", 2) for row in rows) if len(f) > 1 and f[1][:1] == "$"}
        _live["stored"] = (sign, {digest(f.encode("utf-8", "surrogateescape"), _live["seeds"]) for f in fields})
    return then, _live["stored"][1]


def sift() -> None:
    """Una vez por barrido, ya juzgados los accesos: deja sitio en el mapa. Fuera las respuestas que no son ninguna
    contraseña guardada (los intentos fallidos) y, de las que sí, las de hace rato. Vacío, una llamada al sistema."""
    from arx.modules import bpflsm
    if not active():
        return
    got = bpflsm.map_items(_live["map"], KEY_SIZE, VAL_SIZE, limit=2 * MAP_MAX)
    if not got:
        return
    then, stored = _wanted()
    kept = []
    for k, v in got.items():
        at = struct.unpack_from("<Q", v)[0] / 1e9
        if stored is not None and struct.unpack_from("<Q", k)[0] not in stored:
            if at < then:
                bpflsm.map_delete(_live["map"], k)
        else:
            kept.append((at, k))
    kept.sort(reverse=True)
    for n, (at, k) in enumerate(kept):
        if n >= MAP_MAX // 2 or at < then - KEEP_S:
            bpflsm.map_delete(_live["map"], k)
            _live["dropped"] = max(_live["dropped"], at)


def status() -> dict:
    return config.read_json(config.state_dir() / STATE, {}) or {}


def why_text(st: dict | None = None) -> str:
    st = status() if st is None else st
    return WHY.get(st.get("why") or "starting", WHY["starting"])(st.get("args") or {})
