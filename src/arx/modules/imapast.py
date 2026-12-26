"""Arx · imapast: lo que se ejecutó desde el arranque, según el registro de medidas del núcleo (IMA) (0.1.3).

IMA (en el núcleo desde 2.6.30, en Debian, Ubuntu y RHEL) guarda, con una política de medida, el resumen de cada
ejecutable desde el arranque (`/sys/kernel/security/ima/binary_runtime_measurements`). Aquí:

  · read_log / parse_binary / parse_ascii: el registro (plantillas ima-ng, ima-sig, ima-buf, ima-modsig; «ima», la
    antigua, solo con su resumen de plantilla).
  · rules / exec_measured: la política en vigor (leída del núcleo, o deducida de `ima_policy=` en la línea de arranque)
    y si el ejecutable de un proceso, en su sistema de ficheros y con su uid, tenía que estar medido.
  · explain(pid): la cadena del proceso hasta PID 1; de cada eslabón, si lo que corre (el inodo de /proc/<pid>/exe,
    leído ahora) está en el registro con ese resumen, si es la copia de un paquete y si su sitio lo mide la política.
    Veredicto: «explained» solo si todos lo están; «unmeasured» (no está, o corre de un sitio que la política no mide),
    «unpackaged» (medido, de ningún paquete), «not_package_copy» (en la ruta de un paquete con otro contenido).
  · proposed_policy: la política que propone Arx: todo exec y todo mmap ejecutable, también de tmpfs y memfd, salvo los
    pseudo-sistemas.

Solo lee. Quien lo usa: `rootpast`, la primera mirada a lo que ya corría.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import os
import struct

from arx.textio import textlines

BINARY = "/sys/kernel/security/ima/binary_runtime_measurements"
ASCII = "/sys/kernel/security/ima/ascii_runtime_measurements"
POLICY = "/sys/kernel/security/ima/policy"
ETC_POLICY = "/etc/ima/ima-policy"
MAX_LOG = 64 * 1024 * 1024
MAX_CHAIN = 64
MAX_EXE = 1024 * 1024 * 1024   # un ejecutable mayor no se lee entero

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
    return algo.decode("ascii", "replace"), digest, nng.rstrip(b"\0").decode("utf-8", "surrogateescape")


def parse_binary(data: bytes) -> list[Entry]:
    """binary_runtime_measurements (little endian: aarch64, x86-64, o `ima_canonical_fmt`). Para en la primera
    entrada rota (no se inventa nada de lo que no se pudo leer)."""
    out, off = [], 0
    while off + 28 <= len(data):
        pcr, = struct.unpack_from("<I", data, off)
        th = data[off + 4:off + 24]
        (nlen,) = struct.unpack_from("<I", data, off + 24)
        off += 28
        if nlen > 255 or off + nlen > len(data):
            break
        name = data[off:off + nlen].decode("ascii", "replace")
        off += nlen
        if name == "ima":   # la antigua: 20 bytes de resumen y el nombre con su longitud, sin longitud total
            if off + 24 > len(data):
                break
            dig = data[off:off + 20]
            (ln,) = struct.unpack_from("<I", data, off + 20)
            if off + 24 + ln > len(data):
                break
            path = data[off + 24:off + 24 + ln].decode("utf-8", "surrogateescape")
            out.append(Entry(pcr, th, name, "sha1", dig, path))
            off += 24 + ln
            continue
        if off + 4 > len(data):
            break
        (dlen,) = struct.unpack_from("<I", data, off)
        off += 4
        if off + dlen > len(data):
            break
        tdata = data[off:off + dlen]
        off += dlen
        try:
            algo, dig, path = parse_template(name, tdata)
        except ValueError:
            break
        out.append(Entry(pcr, th, name, algo, dig, path, tdata))
    return out


def parse_ascii(text: str) -> list[Entry]:
    """ascii_runtime_measurements: «pcr resumen-plantilla plantilla algo:resumen nombre [firma]». El nombre puede
    llevar espacios; con ima-sig/ima-modsig la firma (hex) va al final y se quita si lo parece."""
    out = []
    for line in textlines(text):
        parts = line.split(" ", 4)
        if len(parts) < 5:
            continue
        pcr, th, name, dig, rest = parts
        try:
            pcr_n, th_b = int(pcr), bytes.fromhex(th)
        except ValueError:
            continue
        algo, sep, hx = dig.partition(":")
        if not sep:
            algo, hx = "sha1", dig
        if name in ("ima-sig", "ima-modsig") and " " in rest:
            head, _, tail = rest.rpartition(" ")
            if tail and all(c in "0123456789abcdef" for c in tail):
                rest = head
        try:
            out.append(Entry(pcr_n, th_b, name, algo, bytes.fromhex(hx), rest))
        except ValueError:
            continue
    return out


def read_log(binary: str = BINARY, ascii_path: str = ASCII) -> list[Entry] | None:
    """El registro (el binario, que trae los datos con que se rehace el PCR; si no, el de texto). None sin IMA."""
    for path, parse in ((binary, parse_binary), (ascii_path, lambda b: parse_ascii(b.decode("utf-8", "surrogateescape")))):
        try:
            with open(path, "rb") as f:
                return parse(f.read(MAX_LOG))
        except OSError:
            continue
    return None


def index(entries: list[Entry]) -> dict:
    """{"digest": {(algo, hex): {rutas}}, "path": {ruta: {(algo, hex)}}} de lo medido (sin violaciones)."""
    by_digest: dict = {}
    by_path: dict = {}
    for e in entries:
        if e.violation or e.template == "ima-buf":
            continue
        k = (e.algo, e.digest.hex())
        by_digest.setdefault(k, set()).add(e.path)
        for p in {e.path, e.path.removesuffix(" (deleted)")}:
            by_path.setdefault(p, set()).add(k)
    return {"digest": by_digest, "path": by_path, "algos": sorted({a for a, _ in by_digest}) or ["sha256"]}


# ── la política ───────────────────────────────────────────────────────────────────────────────────────────────────
def parse_rules(text: str) -> list[dict]:
    """Reglas de política de IMA (Documentation/ABI/testing/ima_policy): acción y condiciones clave=valor."""
    rules = []
    for line in textlines(text):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        words = line.split()
        r: dict = {"action": words[0]}
        for w in words[1:]:
            k, sep, v = w.partition("=")
            if not sep:
                continue
            if k == "fsmagic":
                try:
                    r[k] = int(v, 16)
                except ValueError:
                    r["unknown"] = True
            elif k in ("uid", "euid", "fowner"):
                try:
                    r[k] = int(v)
                except ValueError:
                    r["unknown"] = True
            elif k in ("uid>", "uid<", "euid>", "euid<"):
                r["unknown"] = True
            else:
                r[k] = v
        rules.append(r)
    return rules


def rules(policy: str = POLICY, cmdline: str = "/proc/cmdline", etc: str = ETC_POLICY,
          entries: list[Entry] | None = None) -> tuple[list[dict] | None, str]:
    """(reglas, de dónde): la política que el núcleo deja leer (CONFIG_IMA_READ_POLICY), la de `ima_policy=` de la
    línea de arranque, o /etc/ima/ima-policy si el registro dice que se cargó (systemd la escribe al arrancar: hay
    medidas además de boot_aggregate). (None, «none») sin política de medida."""
    try:
        with open(policy, encoding="utf-8", errors="replace", newline="\n") as f:
            got = parse_rules(f.read())
        return got, "kernel"
    except OSError:
        pass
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
    if entries is not None and any(e.path != "boot_aggregate" and e.template != "ima-buf" for e in entries):
        try:
            with open(etc, encoding="utf-8", errors="replace", newline="\n") as f:
                return parse_rules(f.read()), "file"
        except OSError:
            pass
    return None, "none"


def exec_measured(rule_list: list[dict] | None, fsmagic: int | None, uid: int) -> bool | None:
    """¿Mide la política el exec de un fichero en un sistema con ese fsmagic por ese uid? La primera regla de medida
    que casa decide (como ima_match_policy para la acción MEASURE). None si no se puede saber."""
    if rule_list is None:
        return False
    for r in rule_list:
        if r.get("action") not in ("measure", "dont_measure"):
            continue
        func = r.get("func")
        if func and func not in ("BPRM_CHECK", "MMAP_CHECK", "FILE_MMAP"):
            continue
        mask = r.get("mask")
        if mask and mask.lstrip("^") != "MAY_EXEC":
            continue
        if r.get("unknown"):
            return None
        if "fsmagic" in r:
            if fsmagic is None:
                return None
            if r["fsmagic"] != fsmagic:
                continue
        if "uid" in r and r["uid"] != uid:
            continue
        if "euid" in r and r["euid"] != uid:
            continue
        if any(k in r for k in ("fsuuid", "fowner", "obj_user", "obj_role", "obj_type", "subj_user", "subj_role",
                                "subj_type", "fsname", "label")):
            return None   # condiciones que aquí no se comprueban: no se afirma nada
        return r["action"] == "measure"
    return False


def proposed_policy() -> str:
    """La política que Arx propone: medir todo exec y todo mmap ejecutable (también en tmpfs y memfd, que tcb no
    mide) y los módulos; nada de los pseudo-sistemas. systemd la carga al arrancar desde /etc/ima/ima-policy;
    `ima_policy=tcb` en la línea de arranque mide además desde el initrd."""
    lines = ["# Arx: IMA measures what runs, from the moment systemd loads this policy"]
    lines += [f"dont_measure fsmagic=0x{FS_MAGIC[f]:x}" for f in PSEUDO_FS]
    lines += ["measure func=BPRM_CHECK mask=MAY_EXEC", "measure func=MMAP_CHECK mask=MAY_EXEC",
              "measure func=MODULE_CHECK", "measure func=FIRMWARE_CHECK"]
    return "\n".join(lines) + "\n"


# ── los procesos ──────────────────────────────────────────────────────────────────────────────────────────────────
_libc = None


def _fstype_magic(fd: int) -> int | None:
    """f_type de fstatfs del fichero abierto (el inodo que corre, también uno borrado o un memfd)."""
    global _libc
    try:
        if _libc is None:
            _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        buf = ctypes.create_string_buffer(256)
        if _libc.fstatfs(fd, buf) != 0:
            return None
        return struct.unpack_from("<q", buf.raw, 0)[0] & 0xFFFFFFFF
    except (OSError, AttributeError):
        return None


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
        key = ("hash", st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if memo is not None and key in memo:
            return memo[key]
        if st.st_size > MAX_EXE:
            return None
        magic = _fstype_magic(fd)
        hs = {a: hashlib.new(a) for a in {*algos, "md5", "sha256"}}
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


def explain(pid: int, idx: dict | None, rule_list: list[dict] | None, source: str, proc: str = "/proc",
            copy=package_copy, memo: dict | None = None) -> dict:
    """La cadena del proceso contra lo medido. PID 1 con la política cargada por systemd (no por la línea de
    arranque) arrancó antes de que hubiera política: no cuenta como no medido. `memo`: lo ya mirado en esta pasada
    (los antecesores se repiten de una cadena a otra)."""
    links = []
    memo = {} if memo is None else memo
    for p in chain(pid, proc):
        if p not in memo:
            memo[p] = exe_facts(p, idx, rule_list, proc, copy, memo)
        f = dict(memo[p])
        if f.get("state") == "gone":
            continue
        if p == 1 and f.get("state") == "unmeasured" and not source.startswith("cmdline"):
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
