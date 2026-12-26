"""Arx · imapast: lo que se ejecutó desde el arranque, según el registro de medidas del núcleo (IMA) (0.1.3).

IMA (en el núcleo desde 2.6.30, en Debian, Ubuntu y RHEL) guarda, con una política de medida, el resumen de cada
ejecutable desde el arranque (`/sys/kernel/security/ima/binary_runtime_measurements`). Aquí:

  · iter_binary / iter_ascii: el registro, entrada a entrada, sin tenerlo entero en memoria (plantillas ima-ng, ima-sig,
    ima-buf, ima-modsig; «ima», la antigua, solo con su resumen de plantilla). read_log: entero, para rehacer el PCR.
  · consult(pids): lo que dice el registro de lo que ejecutan esos procesos, y nada más, mida lo que mida el registro.
  · rules / exec_measured: la política en vigor (leída del núcleo, la que entregó Arx, o deducida de `ima_policy=` en la
    línea de arranque) y si el ejecutable de un proceso, en su sistema de ficheros y con su uid, tenía que estar medido.
  · explain(pid): la cadena del proceso hasta PID 1; de cada eslabón, si lo que corre (el inodo de /proc/<pid>/exe,
    leído ahora) está en el registro con ese resumen, si es la copia de un paquete y si su sitio lo mide la política.
    Veredicto: «explained» solo si todos lo están; «unmeasured» (no está, o corre de un sitio que la política no mide),
    «unpackaged» (medido, de ningún paquete), «not_package_copy» (en la ruta de un paquete con otro contenido).
  · proposed_policy: la política que propone Arx: todo exec y todo mmap ejecutable, también de tmpfs y memfd, salvo los
    pseudo-sistemas.

Solo lee. Quien lo usa: `rootpast`, la primera mirada a lo que ya corría.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import struct

from arx.textio import textlines

BINARY = "/sys/kernel/security/ima/binary_runtime_measurements"
ASCII = "/sys/kernel/security/ima/ascii_runtime_measurements"
POLICY = "/sys/kernel/security/ima/policy"
ETC_POLICY = "/etc/ima/ima-policy"
CHUNK = 1024 * 1024            # el registro se lee por trozos: no tiene tope
MAX_FIELD = 16 * 1024 * 1024   # una entrada mayor no es una entrada: el registro está roto ahí
MAX_CHAIN = 64
MAX_EXE = 1024 * 1024 * 1024   # un ejecutable mayor no se lee entero
ALSO_AS = 8                    # otras rutas que se recuerdan de un mismo contenido
LOAD_MARGIN_S = 1.0            # lo que tarda en asentarse la política al cargarla
PF_FORKNOEXEC = 0x40           # include/linux/sched.h: hijo de fork que aún no ha hecho exec

# fsmagic (include/uapi/linux/magic.h) de lo que las políticas nombran y de los sistemas de ficheros corrientes
FS_MAGIC = {"proc": 0x9FA0, "sysfs": 0x62656572, "debugfs": 0x64626720, "tmpfs": 0x01021994, "devpts": 0x1CD1,
            "binfmt_misc": 0x42494E4D, "securityfs": 0x73636673, "selinuxfs": 0xF97CFF8C, "smackfs": 0x43415D53,
            "cgroup": 0x27E0EB, "cgroup2": 0x63677270, "nsfs": 0x6E736673, "efivarfs": 0xDE5E81E4,
            "overlay": 0x794C7630, "ramfs": 0x858458F6, "ext4": 0xEF53, "ext3": 0xEF53, "ext2": 0xEF53,
            "xfs": 0x58465342, "btrfs": 0x9123683E, "squashfs": 0x73717368, "vfat": 0x4D44, "nfs": 0x6969,
            "nfs4": 0x6969, "fuse": 0x65735546, "zfs": 0x2FC12FC1, "f2fs": 0xF2F52010, "erofs": 0xE0F5E1E2,
            "bpf": 0xCAFE4A11, "tracefs": 0x74726163, "hugetlbfs": 0x958458F6, "devtmpfs": 0x01021994}
PSEUDO_FS = ("proc", "sysfs", "debugfs", "devpts", "binfmt_misc", "securityfs", "selinuxfs", "smackfs", "cgroup",
             "cgroup2", "nsfs", "efivarfs", "bpf", "tracefs")

# ima_policy=tcb (security/integrity/ima/ima_policy.c: dont_measure_rules + original_measurement_rules)
TCB_RULES = ([{"action": "dont_measure", "fsmagic": FS_MAGIC[f]} for f in
              ("proc", "sysfs", "debugfs", "tmpfs", "devpts", "binfmt_misc", "securityfs", "selinuxfs", "smackfs",
               "cgroup2", "nsfs", "efivarfs")] +
             [{"action": "measure", "func": "MMAP_CHECK", "mask": "MAY_EXEC"},
              {"action": "measure", "func": "BPRM_CHECK", "mask": "MAY_EXEC"},
              {"action": "measure", "func": "FILE_CHECK", "mask": "MAY_READ", "uid": 0},
              {"action": "measure", "func": "MODULE_CHECK"}, {"action": "measure", "func": "FIRMWARE_CHECK"}])
EXEC_FUNCS = ("BPRM_CHECK", "MMAP_CHECK", "FILE_MMAP")   # las reglas que miden lo que se ejecuta
EXEC_TCB_RULES = [r for r in TCB_RULES if r.get("func") != "FILE_CHECK"]


class Entry:
    """Una medida: PCR, resumen de plantilla (SHA-1), plantilla, el resumen del fichero (algoritmo y bytes), su
    nombre y los datos de plantilla tal como el núcleo los resume (vacíos si vino del registro en texto)."""
    __slots__ = ("pcr", "template_hash", "template", "algo", "digest", "path", "data")

    def __init__(self, pcr, template_hash, template, algo, digest, path, data=b""):
        self.pcr, self.template_hash, self.template = pcr, template_hash, template
        self.algo, self.digest, self.path, self.data = algo, digest, path, data

    @property
    def violation(self) -> bool:
        """Una violación (ToMToU, abierto para escribir mientras se medía): el núcleo apunta ceros y extiende 0xff."""
        return not any(self.template_hash)

    def __repr__(self) -> str:
        return f"Entry({self.pcr}, {self.template}, {self.algo}:{self.digest.hex()[:12]}, {self.path!r})"


# ── el registro ──────────────────────────────────────────────────────────────────────────────────────────────────
def _fields(data: bytes) -> list[bytes]:
    out, off = [], 0
    while off < len(data):
        if off + 4 > len(data):
            raise ValueError("field length")
        (n,) = struct.unpack_from("<I", data, off)
        off += 4
        if off + n > len(data):
            raise ValueError("field data")
        out.append(data[off:off + n])
        off += n
    return out


def parse_template(name: str, data: bytes) -> tuple[str, bytes, str]:
    """(algoritmo, resumen, nombre) de los datos de una plantilla con campos d-ng y n-ng."""
    f = _fields(data)
    if len(f) < 2:
        raise ValueError("template fields")
    dng, nng = f[0], f[1]
    algo, sep, digest = dng.partition(b":\0")
    if not sep:   # d-ng sin prefijo: sha1 o md5 (núcleos que no lo ponen para esos dos)
        algo, digest = (b"sha1" if len(dng) == 20 else b"md5"), dng
    algo = algo.rpartition(b":")[2]   # d-ngv2 (ima-ngv2, ima-sigv2) antepone el tipo: «ima:sha256», «verity:sha256»
    return algo.decode("ascii", "replace"), digest, nng.rstrip(b"\0").decode("utf-8", "surrogateescape")


def iter_binary(f, mark: dict | None = None):
    """Las entradas de binary_runtime_measurements (little endian: aarch64, x86-64, o `ima_canonical_fmt`), una a una. Para
    en la primera rota (no se inventa nada de lo que no se pudo leer); mark["complete"] solo si se llegó al final."""
    mark = {} if mark is None else mark
    mark["complete"] = False

    def take(n: int) -> bytes:
        got = f.read(n) if n <= MAX_FIELD else b""
        if len(got) != n:
            raise ValueError("short read")
        return got

    try:
        while head := f.read(28):
            pcr, th, nlen = struct.unpack("<I20sI", head)
            if nlen > 255:
                return
            name = take(nlen).decode("ascii", "replace")
            if name == "ima":   # la antigua: 20 bytes de resumen y el nombre con su longitud, sin longitud total
                dig, ln = struct.unpack("<20sI", take(24))
                yield Entry(pcr, th, name, "sha1", dig, take(ln).decode("utf-8", "surrogateescape"))
                continue
            tdata = take(*struct.unpack("<I", take(4)))
            algo, dig, path = parse_template(name, tdata)
            yield Entry(pcr, th, name, algo, dig, path, tdata)
    except (ValueError, struct.error):
        return
    mark["complete"] = True


def parse_binary(data: bytes) -> list[Entry]:
    return list(iter_binary(io.BytesIO(data)))


def _ascii_entry(line: str) -> Entry | None:
    parts = line.split(" ", 4)
    if len(parts) < 5:
        return None
    pcr, th, name, dig, rest = parts
    what, sep, hx = dig.rpartition(":")
    if name in ("ima-sig", "ima-sigv2", "ima-modsig") and " " in rest:
        head, _, tail = rest.rpartition(" ")
        if tail and all(c in "0123456789abcdef" for c in tail):
            rest = head
    try:
        return Entry(int(pcr), bytes.fromhex(th), name, what.rpartition(":")[2] if sep else "sha1", bytes.fromhex(hx), rest)
    except ValueError:
        return None


def iter_ascii(f, mark: dict | None = None):
    """ascii_runtime_measurements: «pcr resumen-plantilla plantilla algo:resumen nombre [firma]». El nombre puede
    llevar espacios; con ima-sig/ima-modsig la firma (hex) va al final y se quita si lo parece."""
    mark = {} if mark is None else mark
    mark["complete"] = False
    whole = True
    while raw := f.readline(MAX_FIELD):
        line = raw.decode("utf-8", "surrogateescape").rstrip("\n")
        e = _ascii_entry(line)
        if e is not None:
            yield e
        elif line:
            whole = False
    mark["complete"] = whole


def parse_ascii(text: str) -> list[Entry]:
    return list(iter_ascii(io.BytesIO(text.encode("utf-8", "surrogateescape"))))


def _open(path: str):
    return open(path, "rb", buffering=CHUNK)


def entries_of(binary: str = BINARY, ascii_path: str = ASCII, mark: dict | None = None):
    """El registro, entrada a entrada (el binario, que trae los datos con que se rehace el PCR; si no, el de texto). OSError
    si este núcleo no lo tiene."""
    try:
        f, read = _open(binary), iter_binary
    except OSError:
        f, read = _open(ascii_path), iter_ascii
    with f:
        yield from read(f, mark)


def read_log(binary: str = BINARY, ascii_path: str = ASCII) -> list[Entry] | None:
    """El registro entero, en memoria. None sin IMA."""
    try:
        return list(entries_of(binary, ascii_path))
    except OSError:
        return None


def _of_a_file(e: Entry) -> bool:
    return not e.violation and e.template != "ima-buf" and e.path != "boot_aggregate"


def _is_program(e: Entry) -> bool:
    """Un programa que se ejecutó, y no lo que el núcleo mide sin política por el arranque seguro (sus módulos, los núcleos
    de kexec) ni un firmware."""
    return _of_a_file(e) and (e.path.startswith("/memfd:") or e.path.startswith("/") and not re.search(
        r"\.ko(\.(xz|zst|gz))?$|^/boot/|^(/usr)?/lib/firmware/", e.path))


def has_programs() -> bool:
    """¿Apunta ya el núcleo los programas que arrancan?"""
    try:
        return any(_is_program(e) for e in entries_of())
    except OSError:
        return False


def index(entries, want: set | None = None) -> dict:
    """{"digest": {(algo, hex): {rutas}}, "path": {ruta: {(algo, hex)}}} de lo medido (sin violaciones). Con `want`, solo de
    esos resúmenes: lo que ocupa depende de lo que se busca, no de lo que mide el registro."""
    by_digest: dict = {}
    by_path: dict = {}
    algos: set = set()
    for e in entries:
        if not _of_a_file(e):
            continue
        algos.add(e.algo)
        k = (e.algo, e.digest.hex())
        if want is not None and k not in want:
            continue
        paths = by_digest.setdefault(k, set())
        if want is None or len(paths) < ALSO_AS:
            paths.add(e.path)
        for p in {e.path, e.path.removesuffix(" (deleted)")}:
            if want is None or p in want:
                by_path.setdefault(p, set()).add(k)
    return {"digest": by_digest, "path": by_path, "algos": sorted(algos) or ["sha256"], "want": want, "complete": True,
            "since": None}


def consult(pids, proc: str = "/proc", memo: dict | None = None) -> dict | None:
    """Lo que dice el registro de lo que ejecutan esos procesos y sus cadenas. Primero se resume lo que corre y después se lee
    el registro: lo que arrancó mientras tanto ya está en él. None sin registro."""
    from arx.modules import imaplan
    memo = {} if memo is None else memo
    pids = {q for p in pids for q in chain(p, proc)}
    try:
        algos = {e.algo for _, e in zip(range(64), (e for e in entries_of() if _of_a_file(e)))}
        idx = None
        for _ in range(3):   # un registro con otro algoritmo más adelante: se resume también con él y se vuelve a leer
            want: set = set()
            for p in pids:
                got = _hash_running(p, proc, sorted(algos), memo)
                if got is None:
                    continue
                want.update((a, h) for a, h in got[0].items())
                try:
                    want.add(os.readlink(f"{proc}/{p}/exe").removesuffix(" (deleted)"))
                except OSError:
                    pass
            mark: dict = {}
            idx = index(entries_of(mark=mark), want)
            idx["complete"], idx["since"] = mark["complete"], imaplan.loaded_here()
            if set(idx["algos"]) <= algos:
                break
            algos |= set(idx["algos"])
        return idx
    except OSError:
        return None


# ── la política ───────────────────────────────────────────────────────────────────────────────────────────────────
def parse_rules(text: str) -> list[dict]:
    """Reglas de política de IMA (Documentation/ABI/testing/ima_policy): acción y condiciones clave=valor. Una
    condición que no se sabe comprobar se apunta («unknown»): de esa regla no se afirma nada."""
    rules = []
    for line in textlines(text):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        words = line.split()
        r: dict = {"action": words[0]}
        for w in words[1:]:
            k, sep, v = w.partition("=")
            if not sep:   # «uid>1000», o una marca suelta: una condición que aquí no se comprueba
                r["unknown"] = True
            elif k == "fsmagic":
                try:
                    r[k] = int(v, 16)
                except ValueError:
                    r["unknown"] = True
            elif k == "uid":
                try:
                    r[k] = int(v)
                except ValueError:
                    r["unknown"] = True
            elif k in ("func", "mask", "template", "pcr"):
                r[k] = v
            else:
                r["unknown"] = True
        rules.append(r)
    return rules


def _of_exec(r: dict) -> bool:
    """¿Decide la regla si se mide lo que se ejecuta?"""
    return (r.get("action") in ("measure", "dont_measure") and r.get("func") in (None, *EXEC_FUNCS)
            and (r.get("mask") or "MAY_EXEC").lstrip("^") == "MAY_EXEC")


def rules(policy: str = POLICY, cmdline: str = "/proc/cmdline", etc: str = ETC_POLICY,
          entries: list[Entry] | None = None) -> tuple[list[dict] | None, str]:
    """(reglas, de dónde): la política que el núcleo deja leer (CONFIG_IMA_READ_POLICY), la que le entregó Arx en este
    arranque, la de `ima_policy=` de la línea de arranque, o /etc/ima/ima-policy si el registro dice que se cargó (systemd la
    escribe al arrancar). (None, «none») si ninguna mide lo que se ejecuta: que un programa no esté en el registro no dice
    nada."""
    from arx.modules import imaplan
    try:
        with open(policy, encoding="utf-8", errors="replace", newline="\n") as f:
            got = parse_rules(f.read())
        return (got, "kernel") if any(r["action"] == "measure" and _of_exec(r) for r in got) else (None, "none")
    except OSError:
        pass
    if imaplan.loaded_here() is not None:
        return parse_rules(proposed_policy()), "arx"
    try:
        with open(cmdline, encoding="utf-8", errors="replace", newline="\n") as f:
            words = f.read().split()
    except OSError:
        words = []
    names = [p for w in words if w.startswith("ima_policy=") for p in w.split("=", 1)[1].split("|")]
    if "tcb" in names:
        return list(TCB_RULES), "cmdline:tcb"
    if "exec_tcb" in names:
        return list(EXEC_TCB_RULES), "cmdline:exec_tcb"
    if os.path.exists(etc) and (has_programs() if entries is None else any(map(_is_program, entries))):
        try:
            with open(etc, encoding="utf-8", errors="replace", newline="\n") as f:
                got = parse_rules(f.read())
            if any(r["action"] == "measure" and _of_exec(r) for r in got):
                return got, "file"
        except OSError:
            pass
    return None, "none"


def exec_measured(rule_list: list[dict] | None, fsmagic: int | None, uid: int) -> bool | None:
    """¿Mide la política el exec de un fichero en un sistema con ese fsmagic por ese uid? La primera regla de medida
    que casa decide (como ima_match_policy para la acción MEASURE). None si no se puede saber."""
    if rule_list is None:
        return False
    for r in rule_list:
        if not _of_exec(r):
            continue
        if "uid" in r and r["uid"] != uid:
            continue
        if "fsmagic" in r:
            if fsmagic is None:
                return None
            if r["fsmagic"] != fsmagic:
                continue
        if r.get("unknown"):   # condiciones que aquí no se comprueban: no se afirma nada
            return None
        return r["action"] == "measure"
    return False


def proposed_policy() -> str:
    """La política que Arx propone (imaplan): medir todo exec y todo mmap ejecutable (también en tmpfs y memfd, que tcb no
    mide) y los módulos; nada de los pseudo-sistemas."""
    lines = ["# Arx: IMA measures what runs, from the moment Arx's service gives this policy to the kernel"]
    lines += [f"dont_measure fsmagic=0x{FS_MAGIC[f]:x}" for f in PSEUDO_FS]
    lines += ["measure func=BPRM_CHECK mask=MAY_EXEC", "measure func=MMAP_CHECK mask=MAY_EXEC",
              "measure func=MODULE_CHECK", "measure func=FIRMWARE_CHECK"]
    return "\n".join(lines) + "\n"


# ── los procesos ──────────────────────────────────────────────────────────────────────────────────────────────────
def _fstype_magic(fd: int) -> int | None:
    """f_type de fstatfs del fichero abierto (el inodo que corre, también uno borrado o un memfd); None fuera de Linux."""
    from arx.modules import safepath
    return safepath._fs_type(fd)


def _status(pid: int, proc: str) -> tuple[int, int] | None:
    """(uid real, ppid)."""
    try:
        uid = ppid = None
        with open(f"{proc}/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                elif line.startswith("PPid:"):
                    ppid = int(line.split()[1])
        return (uid, ppid) if uid is not None and ppid is not None else None
    except (OSError, ValueError, IndexError):
        return None


def _hash_running(pid: int, proc: str, algos: list[str], memo: dict | None = None) -> tuple[dict, int | None] | None:
    """Resúmenes del ejecutable que corre (el inodo de /proc/<pid>/exe, leído ahora) y su fsmagic. `memo`: un fichero se
    lee una vez por pasada, lo corran los procesos que lo corran."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(f"{proc}/{pid}/exe", os.O_RDONLY | os.O_CLOEXEC)   # nunca espera a un FUSE ajeno
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        names = {*algos, "md5", "sha256"}
        key = ("hash", " ".join(sorted(names)), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if memo is not None and key in memo:
            return memo[key]
        if st.st_size > MAX_EXE:
            return None
        magic = _fstype_magic(fd)
        hs = {}
        for a in names:
            try:   # no es para firmar nada: un núcleo en modo FIPS deja usarlos así; el que no esté, no se compara
                hs[a] = hashlib.new(a, usedforsecurity=False)
            except ValueError:
                continue
        while b := os.read(fd, 1 << 20):
            for h in hs.values():
                h.update(b)
        got = {a: h.hexdigest() for a, h in hs.items()}, magic
        if memo is not None:
            memo[key] = got
        return got
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)


def package_copy(path: str, digests: dict) -> tuple[str | bool | None, bool | None]:
    """(paquete dueño de la ruta, ¿lo que corre es su copia?), con lo que el paquete dice de ese fichero (dpkg, su
    md5sums sellado; rpm, su cabecera firmada). (None, None): no es de ningún paquete. (False, None): el gestor no
    contesta, y no se afirma nada."""
    from arx.modules import provenance
    try:
        if not provenance.available():
            return False, None
        pkg = provenance.package_of(path)
        if not pkg:
            return None, None
        want = {(a, h) for a, h in provenance.expected_digests(path, pkg) or () if a in digests}
    except Exception:  # noqa: BLE001 - sin respuesta del gestor no se afirma nada
        return False, None
    return pkg, any(digests[a] == h for a, h in want) if want else None


def _replaced_by_update(pid: int, path: str, proc: str) -> bool | None:
    """¿Es lo de antes de una actualización de su paquete? El fichero se borró, en su sitio está hoy la copia intacta del
    paquete, y el gestor cambió ese paquete después de que el proceso arrancara (exeid). None si el gestor no contesta o
    tiene una operación a medias."""
    from arx.modules import exeid, procid
    try:
        got = exeid._updated(pid, f"{proc}/{pid}/exe", path)
        if got is None:
            return None
        return got == exeid.UPDATED and procid.package_state(path) == "intact"
    except Exception:  # noqa: BLE001 - sin poder probarlo, no se afirma nada
        return None


def exe_facts(pid: int, idx: dict | None, rule_list: list[dict] | None, proc: str = "/proc", copy=package_copy,
              memo: dict | None = None, updated=_replaced_by_update) -> dict:
    """De un proceso: ejecutable, uid, si lo que corre está medido (por resumen: la ruta pudo cambiar o borrarse
    después), si su sitio lo mide la política y si es la copia de un paquete. Sin registro (`idx` None), `measured` es
    None y solo cuenta el paquete."""
    st = _status(pid, proc)
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        return {"pid": pid, "state": "gone"}
    deleted = exe.endswith(" (deleted)")
    path = exe.removesuffix(" (deleted)")
    uid = st[0] if st else -1
    out = {"pid": pid, "exe": path, "deleted": deleted, "uid": uid, "ppid": st[1] if st else None}
    got = _hash_running(pid, proc, idx["algos"] if idx else [], memo)
    if got is None:
        out["state"] = "unreadable"
        return out
    digests, magic = got
    out["fsmagic"], out["sha256"] = magic, digests.get("sha256")
    out["measured"], pm = None, None
    if idx:
        keys = {(a, digests[a]) for a in idx["algos"] if a in digests}
        here = bool(keys & idx["path"].get(path, set()))
        elsewhere = set().union(*(idx["digest"].get(k, set()) for k in keys)) if keys else set()
        out["policy_measures"] = pm = exec_measured(rule_list, magic, uid)
        # medido: con esta ruta y este resumen; o el mismo contenido con otra ruta (renombrado o enlazado después del
        # exec), salvo si la política no mide el sitio de donde corre: entonces lo que corre ahí nadie lo midió
        out["measured"] = here or (bool(elsewhere) and pm is not False)
        if not out["measured"] and (not idx.get("complete", True) or not keys
                                    or (idx.get("want") is not None and not keys <= idx["want"])):
            out["measured"] = None   # el registro no se pudo leer entero, o arrancó después de leerlo: no se afirma nada
        out["known_content"] = bool(elsewhere)
        out["measured_as"] = sorted(elsewhere)[:4]
    pkg, same = (None, None) if path.startswith("/memfd:") else copy(path, digests)
    if deleted and pkg and same is not True:
        up = updated(pid, path, proc)
        if up:
            same = out["updated"] = True
        elif up is None:
            same = None
    out["package"], out["package_copy"] = pkg, same
    if out["measured"] is False and (pm is True or (pm is False and same is not True)):
        out["state"] = "unmeasured"   # si no se sabe qué mide la política, no se afirma; la copia del paquete se basta
    elif same is True:
        out["state"] = "explained"
    elif pkg and same is False:
        out["state"] = "not_package_copy"
    elif pkg is None:
        out["state"] = "unpackaged"
    else:
        out["state"] = "unproven"
    return out


def chain(pid: int, proc: str = "/proc") -> list[int]:
    """El proceso y sus antecesores hasta PID 1 (sin hilos del núcleo)."""
    out, seen = [], set()
    while pid and pid not in seen and len(out) < MAX_CHAIN:
        seen.add(pid)
        out.append(pid)
        st = _status(pid, proc)
        if st is None or st[1] in (0, 2) or pid == 1:
            break
        pid = st[1]
    return out


ORDER = ("unmeasured", "not_package_copy", "unpackaged", "unproven", "unreadable", "explained")


def _older_than(pid: int, since: float, proc: str) -> bool:
    """¿Se arrancó ese programa antes de `since` (CLOCK_BOOTTIME)? De un hijo de fork sin exec, el programa es el de su padre,
    y su hora de inicio no dice cuándo se arrancó: tampoco se afirma que sea posterior."""
    try:
        with open(f"{proc}/{pid}/stat", "rb") as f:
            v = f.read(4096).rpartition(b")")[2].split()
        return bool(int(v[6]) & PF_FORKNOEXEC) or int(v[19]) / os.sysconf("SC_CLK_TCK") < since + LOAD_MARGIN_S
    except (OSError, ValueError, IndexError):
        return False


def explain(pid: int, idx: dict | None, rule_list: list[dict] | None, source: str, proc: str = "/proc",
            copy=package_copy, memo: dict | None = None) -> dict:
    """La cadena del proceso contra lo medido. Lo que arrancó antes de que hubiera política (PID 1 si no va en la línea de
    arranque; lo anterior a la hora en que la entregó Arx) no cuenta como no medido. `memo`: lo ya mirado en esta pasada (los
    antecesores se repiten de una cadena a otra)."""
    links = []
    memo = {} if memo is None else memo
    for p in chain(pid, proc):
        if p not in memo:
            memo[p] = exe_facts(p, idx, rule_list, proc, copy, memo)
        f = dict(memo[p])
        if f.get("state") == "gone":
            continue
        since = (idx or {}).get("since")
        if f.get("state") == "unmeasured" and not source.startswith("cmdline") and (
                p == 1 or (since is not None and _older_than(p, since, proc))):
            f["state"] = "before_policy"
        links.append(f)
    states = [f["state"] for f in links if f["state"] != "before_policy"]
    verdict = next((s for s in ORDER if s in states), "explained") if links else "gone"
    return {"pid": pid, "verdict": verdict, "chain": links}


def template_hashes_ok(entries: list[Entry]) -> int:
    """Cuántas medidas del registro binario tienen el resumen de plantilla que les toca (SHA-1 de sus datos; las
    violaciones, ceros): la coherencia interna del registro leído, -1 en la primera que no."""
    for i, e in enumerate(entries):
        if e.violation or not e.data:
            continue
        if hashlib.sha1(e.data).digest() != e.template_hash:  # noqa: S324 - es el formato del núcleo
            return -1 - i
    return len(entries)
