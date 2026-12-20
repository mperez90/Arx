"""Arx · imapast: lo que se ejecutó desde el arranque, según el registro de medidas del núcleo (IMA), y la cita del TPM
que lo ancla (0.1.3, prototipo de imposibles/08).

Para qué. Lo que ya era root antes de que Arx cargara no tiene linaje con que compararse: `kshield.unexplained_root`
mira de dónde salió (set-uid, padre root, elevación apuntada) y avisa en medio de lo que no se explica. IMA (en el
núcleo desde 2.6.30, en Debian, Ubuntu y RHEL) guarda, con una política de medida, el resumen de cada ejecutable desde
el arranque (`/sys/kernel/security/ima/binary_runtime_measurements`) y lo extiende en el PCR 10 si hay TPM. Aquí:

  · read_log / parse_binary / parse_ascii: el registro (plantillas ima-ng, ima-sig, ima-buf, ima-modsig; «ima»,
    la antigua, solo con su resumen de plantilla).
  · rules / exec_measured: la política en vigor (leída del núcleo, o deducida de `ima_policy=` en la línea de
    arranque) y si el ejecutable de un proceso, en su sistema de ficheros y con su uid, tenía que estar medido.
  · explain(pid): la cadena del proceso hasta PID 1; de cada eslabón, si lo que corre (el inodo de /proc/<pid>/exe,
    leído ahora) está en el registro con ese resumen, si es la copia de un paquete (md5sums de dpkg sellado, o el
    resumen de la cabecera firmada de rpm) y si su sitio lo mide la política. Veredicto: «explained» solo si todos lo
    están; «unmeasured» (tenía que estar y no está, o corre de un sitio que la política no mide), «unpackaged» (medido,
    de ningún paquete), «not_package_copy» (en la ruta de un paquete con otro contenido).
  · judge(found): lo de `unexplained_root` con lo de IMA: sube de medio a alto lo que la cadena medida no explica.
  · anchor(entries): el registro rehecho contra el PCR 10 del TPM (por prefijo: el registro crece mientras se lee).
    Si no cuadra, el registro no es el que el núcleo extendió.
  · parse_quote / verify_quote: el lado del testigo. Una cita del TPM (TPM2_Quote: TPMS_ATTEST y su firma ECDSA P-256
    o RSASSA con la llave de atestación) sobre el PCR 10, con el nonce del testigo; el testigo rehace el PCR con el
    registro que le llega y comprueba que es el citado. El resetCount de la cita cuenta los reinicios.
  · proposed_policy: la política que Arx propone en /etc/ima/ima-policy (systemd la carga al arrancar): todo exec y
    todo mmap ejecutable, también de tmpfs y memfd, salvo los pseudo-sistemas.

Solo lee. El registro sin TPM es memoria del núcleo (un exploit del núcleo lo puede tocar: imposibles/08, K1); con
TPM, el testigo lo comprueba desde fuera con la cita.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import hashlib
import hmac
import os
import struct

BINARY = "/sys/kernel/security/ima/binary_runtime_measurements"
ASCII = "/sys/kernel/security/ima/ascii_runtime_measurements"
POLICY = "/sys/kernel/security/ima/policy"
ETC_POLICY = "/etc/ima/ima-policy"
TPM_SYSFS = "/sys/class/tpm/tpm0"
IMA_PCR = 10
MAX_LOG = 64 * 1024 * 1024
MAX_CHAIN = 64
DIGEST_LEN = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64, "sm3": 32, "md5": 16}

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

TPM_ALG = {0x0004: "sha1", 0x000B: "sha256", 0x000C: "sha384", 0x000D: "sha512", 0x0012: "sm3"}
TPM_ALG_RSA, TPM_ALG_ECC, TPM_ALG_NULL = 0x0001, 0x0023, 0x0010
TPM_ALG_RSASSA, TPM_ALG_ECDSA = 0x0014, 0x0018
TPM_ECC_NIST_P256 = 0x0003
TPM_GENERATED = 0xFF544347
TPM_RH_ENDORSEMENT = 0x4000000B
TPM_ST_ATTEST_QUOTE = 0x8018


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
    for line in text.splitlines():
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
    for path, parse, mode in ((binary, parse_binary, "rb"), (ascii_path, parse_ascii, "r")):
        try:
            with open(path, mode) as f:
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
    for line in text.splitlines():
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
        with open(policy, encoding="utf-8", errors="replace") as f:
            got = parse_rules(f.read())
        return got, "kernel"
    except OSError:
        pass
    try:
        with open(cmdline, encoding="utf-8", errors="replace") as f:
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
            with open(etc, encoding="utf-8", errors="replace") as f:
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
        with open(f"{proc}/{pid}/status", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                elif line.startswith("PPid:"):
                    ppid = int(line.split()[1])
        return (uid, ppid) if uid is not None and ppid is not None else None
    except (OSError, ValueError, IndexError):
        return None


def _hash_running(pid: int, proc: str, algos: list[str]) -> tuple[dict, int | None] | None:
    """Resúmenes del ejecutable que corre (el inodo de /proc/<pid>/exe, leído ahora) y su fsmagic."""
    try:
        fd = os.open(f"{proc}/{pid}/exe", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        magic = _fstype_magic(fd)
        hs = {a: hashlib.new(a) for a in set(algos) | {"md5"}}
        total = 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > MAX_LOG * 16:
                return None
            for h in hs.values():
                h.update(b)
        return {a: h.hexdigest() for a, h in hs.items()}, magic
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)


def package_copy(path: str, digests: dict) -> tuple[str | None, bool | None]:
    """(paquete dueño de la ruta, ¿lo que corre es su copia?): dpkg con el md5sums que Arx selló (pkgseal), rpm con el
    resumen de la cabecera firmada (el mismo sha256 que mide IMA). None si no se puede probar."""
    from arx.modules import pkgdb, provenance
    try:
        pkg = provenance.package_of(path)
    except Exception:  # noqa: BLE001 - sin respuesta del gestor no se afirma nada
        return None, None
    if not pkg:
        return None, None
    wanted = set(provenance._variants(path))
    if pkgdb.backend() == "rpm":
        from arx.modules import rpmtrust
        try:
            for h in rpmtrust._headers(pkg):
                algo = h.digest_algo()
                for f in h.files():
                    if f.path in wanted and f.digest:
                        if rpmtrust.header_verified(h) is None or algo not in digests:
                            return pkg, None
                        return pkg, hmac.compare_digest(f.digest, digests[algo])
        except Exception:  # noqa: BLE001
            return pkg, None
        return pkg, None
    from arx.modules import aptchain
    rel = {p.lstrip("/") for p in wanted}
    for sums in provenance._md5sums_files(pkg):
        if not os.path.isfile(sums):
            continue
        if provenance._sealed_manifest(pkg, sums) is False:
            return pkg, None   # un manifiesto reescrito no prueba nada
        try:
            with open(sums, encoding="utf-8", errors="replace") as f:
                parsed = aptchain.parse_md5sums(f.read()) or {}
        except OSError:
            continue
        for r in rel:
            if r in parsed:
                return pkg, parsed[r] == digests.get("md5")
    return pkg, None


def exe_facts(pid: int, idx: dict, rule_list: list[dict] | None, proc: str = "/proc", copy=package_copy) -> dict:
    """De un proceso: ejecutable, uid, si lo que corre está medido (por resumen: la ruta pudo cambiar o borrarse
    después), si su sitio lo mide la política y si es la copia de un paquete."""
    st = _status(pid, proc)
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        return {"pid": pid, "state": "gone"}
    deleted = exe.endswith(" (deleted)")
    path = exe.removesuffix(" (deleted)")
    uid = st[0] if st else -1
    out = {"pid": pid, "exe": path, "deleted": deleted, "uid": uid, "ppid": st[1] if st else None}
    got = _hash_running(pid, proc, idx["algos"])
    if got is None:
        out["state"] = "unreadable"
        return out
    digests, magic = got
    out["fsmagic"] = magic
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
    out["package"], out["package_copy"] = pkg, same
    if not out["measured"]:
        out["state"] = "unmeasured"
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


def explain(pid: int, idx: dict, rule_list: list[dict] | None, source: str, proc: str = "/proc",
            copy=package_copy, memo: dict | None = None) -> dict:
    """La cadena del proceso contra lo medido. PID 1 con la política cargada por systemd (no por la línea de
    arranque) arrancó antes de que hubiera política: no cuenta como no medido. `memo`: lo ya mirado en esta pasada
    (los antecesores se repiten de una cadena a otra)."""
    links = []
    memo = {} if memo is None else memo
    for p in chain(pid, proc):
        if p not in memo:
            memo[p] = exe_facts(p, idx, rule_list, proc, copy)
        f = dict(memo[p])
        if f.get("state") == "gone":
            continue
        if p == 1 and f.get("state") == "unmeasured" and not source.startswith("cmdline"):
            f["state"] = "before_policy"
        links.append(f)
    states = [f["state"] for f in links if f["state"] != "before_policy"]
    verdict = next((s for s in ORDER if s in states), "explained") if links else "gone"
    return {"pid": pid, "verdict": verdict, "chain": links}


def judge(found: list[dict], proc: str = "/proc", log: list[Entry] | None = None,
          policy: tuple[list[dict] | None, str] | None = None, copy=package_copy) -> list[dict]:
    """Lo de `kshield.unexplained_root` con la cadena medida: «ima» con el veredicto y la cadena; `sev` «high» si no
    la explica (no medido, de ningún paquete, o una ruta de paquete con otro contenido). Sin IMA, sin cambios."""
    entries = read_log() if log is None else log
    rule_list, source = rules(entries=entries) if policy is None else policy
    if not entries or rule_list is None:
        return [dict(e, ima={"verdict": "no_ima", "source": source}) for e in found]
    idx = index(entries)
    out, memo = [], {}
    for e in found:
        ex = explain(int(e["pid"]), idx, rule_list, source, proc, copy, memo)
        ex["source"] = source
        sev = "high" if ex["verdict"] in ("unmeasured", "not_package_copy", "unpackaged") else e.get("sev", "med")
        out.append(dict(e, ima=ex, sev=sev))
    return out


# ── el ancla: PCR 10 ──────────────────────────────────────────────────────────────────────────────────────────────
def _extend_value(e: Entry, bank: str, legacy: bool) -> bytes:
    n = DIGEST_LEN[bank]
    if e.violation:
        return b"\xff" * n
    if bank == "sha1" or legacy:
        return e.template_hash[:n].ljust(n, b"\0")
    if not e.data:
        raise ValueError("template data needed")
    return hashlib.new(bank, e.data).digest()


def replay(entries: list[Entry], bank: str = "sha256", pcr: int = IMA_PCR, legacy: bool = False,
           every: bool = False):
    """El valor del PCR tras extender cada medida (los núcleos ≥ 5.8 extienden cada banco con el resumen de los datos
    de plantilla en su algoritmo; `legacy`: el SHA-1 rellenado con ceros, como antes). `every`: la lista de valores
    tras cada medida (para casar por prefijo)."""
    n = DIGEST_LEN[bank]
    val = b"\0" * n
    seen = []
    for e in entries:
        if e.pcr != pcr:
            continue
        val = hashlib.new(bank, val + _extend_value(e, bank, legacy)).digest()
        if every:
            seen.append(val)
    return seen if every else val


def pcr_now(bank: str = "sha256", n: int = IMA_PCR, root: str = TPM_SYSFS) -> bytes | None:
    """El PCR leído del núcleo (/sys/class/tpm/tpm0/pcr-<banco>/<n>, desde 5.12)."""
    try:
        with open(f"{root}/pcr-{bank}/{n}", encoding="ascii") as f:
            return bytes.fromhex(f.read().strip())
    except (OSError, ValueError):
        return None


def anchor(entries: list[Entry], bank: str = "sha256", read_pcr=pcr_now) -> dict:
    """¿Cuadra el registro con el PCR 10? Se lee el PCR y luego se rehace el registro: si algún prefijo da el PCR, el
    registro es el que se extendió (lo que vino después se midió entre las dos lecturas). «mismatch»: nada lo da."""
    val = read_pcr(bank)
    if val is None:
        return {"anchor": "no tpm", "bank": bank, "entries": len(entries)}
    for legacy in (False, True):
        try:
            seen = replay(entries, bank, legacy=legacy, every=True)
        except ValueError:
            return {"anchor": "no data", "bank": bank, "entries": len(entries)}
        if not seen and not any(val):
            return {"anchor": "tpm", "bank": bank, "entries": 0, "matched": 0}
        for i, v in enumerate(seen):
            if hmac.compare_digest(v, val):
                return {"anchor": "tpm", "bank": bank, "entries": len(seen), "matched": i + 1,
                        **({"legacy": True} if legacy else {})}
    return {"anchor": "mismatch", "bank": bank, "entries": len(entries)}


def template_hashes_ok(entries: list[Entry]) -> int:
    """Cuántas medidas del registro binario tienen el resumen de plantilla que les toca (SHA-1 de sus datos; las
    violaciones, ceros): la coherencia interna del registro leído, -1 en la primera que no."""
    for i, e in enumerate(entries):
        if e.violation or not e.data:
            continue
        if hashlib.sha1(e.data).digest() != e.template_hash:  # noqa: S324 - es el formato del núcleo
            return -1 - i
    return len(entries)


# ── la cita del TPM (el lado del testigo) ─────────────────────────────────────────────────────────────────────────
class _Buf:
    def __init__(self, data: bytes):
        self.data, self.off = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.off + n > len(self.data):
            raise ValueError("short TPM structure")
        b = self.data[self.off:self.off + n]
        self.off += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def b2(self) -> bytes:
        return self.take(self.u16())

    def done(self) -> bool:
        return self.off == len(self.data)


def parse_quote(attest: bytes) -> dict:
    """TPMS_ATTEST de un TPM2_Quote (TCG TPM 2.0 parte 2, 10.12): firmante, nonce, reloj (resetCount = reinicios,
    restartCount = suspensiones), selección de PCR y su resumen."""
    b = _Buf(attest)
    if b.u32() != TPM_GENERATED:
        raise ValueError("not generated by a TPM")
    if b.u16() != TPM_ST_ATTEST_QUOTE:
        raise ValueError("not a quote")
    out = {"signer": b.b2(), "nonce": b.b2()}
    out["clock"], out["reset_count"], out["restart_count"], out["safe"] = b.u64(), b.u32(), b.u32(), b.u8()
    out["firmware"] = b.u64()
    sel = []
    for _ in range(b.u32()):
        alg = TPM_ALG.get(b.u16())
        bits = b.take(b.u8())
        pcrs = [i * 8 + j for i, byte in enumerate(bits) for j in range(8) if byte >> j & 1]
        sel.append((alg, pcrs))
    out["selection"], out["pcr_digest"] = sel, b.b2()
    if not b.done():
        raise ValueError("trailing bytes")
    return out


def parse_public(blob: bytes) -> dict:
    """TPM2B_PUBLIC (o TPMT_PUBLIC) de la llave de atestación: RSA (n, e) o ECC P-256 (x, y), y su nombre."""
    b = _Buf(blob)
    size = struct.unpack(">H", blob[:2])[0] if len(blob) >= 2 else 0
    if size == len(blob) - 2:
        b.take(2)
    start = b.off
    kind, name_alg, attrs = b.u16(), b.u16(), b.u32()
    b.b2()   # authPolicy
    out: dict = {"type": kind, "name_alg": TPM_ALG.get(name_alg), "attrs": attrs}
    sym = b.u16()
    if sym != TPM_ALG_NULL:
        b.u16(), b.u16()
    scheme = b.u16()
    if scheme != TPM_ALG_NULL:
        out["scheme_hash"] = TPM_ALG.get(b.u16())
    out["scheme"] = scheme
    if kind == TPM_ALG_RSA:
        out["bits"] = b.u16()
        out["e"] = b.u32() or 65537
        out["n"] = int.from_bytes(b.b2(), "big")
    elif kind == TPM_ALG_ECC:
        out["curve"] = b.u16()
        kdf = b.u16()
        if kdf != TPM_ALG_NULL:
            b.u16()
        out["x"], out["y"] = b.b2(), b.b2()
    else:
        raise ValueError("key type")
    tpmt = b.data[start:b.off]
    if out["name_alg"]:
        out["name"] = struct.pack(">H", name_alg) + hashlib.new(out["name_alg"], tpmt).digest()
    return out


def parse_signature(sig: bytes) -> dict:
    """TPMT_SIGNATURE: RSASSA (la firma) o ECDSA (r, s), con su hash."""
    b = _Buf(sig)
    alg, halg = b.u16(), TPM_ALG.get(b.u16())
    if alg == TPM_ALG_RSASSA:
        return {"alg": "rsassa", "hash": halg, "sig": b.b2()}
    if alg == TPM_ALG_ECDSA:
        return {"alg": "ecdsa", "hash": halg, "r": int.from_bytes(b.b2(), "big"), "s": int.from_bytes(b.b2(), "big")}
    raise ValueError("signature scheme")


def _sig_ok(pub: dict, sig: dict, message: bytes) -> bool:
    if sig.get("hash") != "sha256":
        return False
    if sig["alg"] == "ecdsa" and pub["type"] == TPM_ALG_ECC and pub.get("curve") == TPM_ECC_NIST_P256:
        from arx import p256
        point = b"\x04" + pub["x"].rjust(32, b"\0") + pub["y"].rjust(32, b"\0")
        return p256.verify(point, message, sig["r"], sig["s"])
    if sig["alg"] == "rsassa" and pub["type"] == TPM_ALG_RSA:
        from arx import attest
        return attest.rsa_verify_sha256(pub["n"], pub["e"], message, sig["sig"])
    return False


def qualified_name(parent_qn: bytes, name: bytes) -> bytes:
    """Nombre cualificado (TPM 2.0 parte 1, 16): QN = nameAlg ‖ H(QN del padre ‖ nombre); el de una jerarquía es su
    asa (4 bytes)."""
    alg = TPM_ALG.get(struct.unpack(">H", name[:2])[0])
    if not alg:
        raise ValueError("name algorithm")
    return name[:2] + hashlib.new(alg, parent_qn + name).digest()


def ak_signer(ek_public: bytes, ak_public: bytes) -> bytes:
    """El qualifiedSigner que pone el TPM en la cita de una llave de atestación hija de la EK (jerarquía de
    endoso): lo que el testigo espera tras emparejar la AK con la EK."""
    ek, ak = parse_public(ek_public), parse_public(ak_public)
    return qualified_name(qualified_name(struct.pack(">I", TPM_RH_ENDORSEMENT), ek["name"]), ak["name"])


def verify_quote(attest: bytes, signature: bytes, ak_public: bytes, nonce: bytes, pcrs: dict,
                 last_reset: int | None = None, signer: bytes | None = None) -> dict:
    """El testigo: ¿la cita es de esa llave, con su nonce, y sus PCR son los que da el registro? `pcrs`:
    {(banco, n): valor} rehechos por el testigo (PCR 10 con replay(); los demás, los que espera). `signer`: el nombre
    cualificado esperado (ak_signer), si el testigo emparejó la AK con su EK. {"ok": bool, "why": ...,
    "reset_count": ..., "rebooted": ...}."""
    try:
        q = parse_quote(attest)
        pub = parse_public(ak_public)
        sig = parse_signature(signature)
    except (ValueError, struct.error) as ex:
        return {"ok": False, "why": f"malformed: {ex}"}
    if not _sig_ok(pub, sig, attest):
        return {"ok": False, "why": "signature"}
    if signer is not None and not hmac.compare_digest(q["signer"], signer):
        return {"ok": False, "why": "signer"}
    if not hmac.compare_digest(q["nonce"], nonce):
        return {"ok": False, "why": "nonce"}
    cat = b""
    for bank, sel in q["selection"]:
        for n in sel:
            v = pcrs.get((bank, n))
            if v is None:
                return {"ok": False, "why": f"pcr {bank}:{n} not supplied"}
            cat += v
    if not hmac.compare_digest(hashlib.new(sig["hash"], cat).digest(), q["pcr_digest"]):
        return {"ok": False, "why": "pcr digest", "reset_count": q["reset_count"]}
    out = {"ok": True, "reset_count": q["reset_count"], "restart_count": q["restart_count"], "clock": q["clock"]}
    if last_reset is not None:
        out["rebooted"] = q["reset_count"] != last_reset
    return out
