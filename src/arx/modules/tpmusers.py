"""Arx · tpmusers: quién más usa el TPM de este servidor, y a quién deja abrirlo el LSM de Arx sin aviso.

Tercera revisión de L3 (T1). El LSM de R6 negaba /dev/tpmrm0 y /dev/tpm0 a todo lo que no fuera Arx, y eso rompe usos
legítimos con el gate en marcha: systemd abriendo credenciales cifradas (LoadCredentialEncrypted=) al arrancar un
servicio, un volumen de /etc/crypttab con tpm2-device= que se abre tarde, tpm2-abrmd, systemd-pcrphase/pcrextend, un
agente de atestación. Ahora:
  · pasan sin aviso PID 1 y lo que PID 1 lanza (su padre es PID 1) con uno de estos ejecutables (su inodo y su
    dispositivo, en un mapa del núcleo): systemd y systemd-executor (donde systemd abre LoadCredentialEncrypted),
    systemd-cryptsetup (crypttab), systemd-pcrextend/pcrphase/tpm2-setup, tpm2-abrmd y el agente de keylime;
  · el resto que abra el TPM y no sea Arx: se AVISA (alto), no se niega; con `protect.tpm_strict` (el administrador lo
    endurece), se niega como en R6;
  · `arx doctor` y `arx service install` dicen qué otros usuarios del TPM hay aquí (crypttab, unidades con credenciales
    cifradas, tpm2-abrmd, clevis, keylime, procesos con el TPM abierto) y cuáles quedarían negados en modo estricto.
Lo de quién lo tenía abierto ANTES de cargar el LSM (un descriptor abierto no pasa por file_open) lo dice el gate al
arrancar (T6).
"""
from __future__ import annotations

import glob
import os
import re

DEVICES = ("/dev/tpmrm0", "/dev/tpm0")
# (nombre, rutas posibles): lo que PID 1 lanza y usa el TPM por su cuenta
EXES = (
    ("systemd", ("/usr/lib/systemd/systemd", "/lib/systemd/systemd")),
    ("systemd-executor", ("/usr/lib/systemd/systemd-executor", "/lib/systemd/systemd-executor")),
    ("systemd-cryptsetup", ("/usr/lib/systemd/systemd-cryptsetup", "/lib/systemd/systemd-cryptsetup",
                            "/usr/bin/systemd-cryptsetup")),
    ("systemd-pcrextend", ("/usr/lib/systemd/systemd-pcrextend", "/lib/systemd/systemd-pcrextend")),
    ("systemd-pcrphase", ("/usr/lib/systemd/systemd-pcrphase", "/lib/systemd/systemd-pcrphase")),
    ("systemd-tpm2-setup", ("/usr/lib/systemd/systemd-tpm2-setup", "/lib/systemd/systemd-tpm2-setup")),
    ("tpm2-abrmd", ("/usr/sbin/tpm2-abrmd", "/usr/bin/tpm2-abrmd")),
    ("keylime_agent", ("/usr/bin/keylime_agent", "/usr/local/bin/keylime_agent")),
)
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system",
             "/usr/local/lib/systemd/system")
CRYPTTAB = "/etc/crypttab"
_ENC = re.compile(r"^\s*(LoadCredentialEncrypted|SetCredentialEncrypted)\s*=", re.M)


def _mounts(path: str = "/proc/self/mountinfo") -> list[tuple[str, int]]:
    """(punto de montaje, dispositivo del superbloque en el formato del núcleo), del más largo al más corto. El de
    mountinfo es el de i_sb->s_dev (en btrfs, el `st_dev` de stat es el del subvolumen y no coincide)."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) < 5 or ":" not in parts[2]:
                    continue
                major, minor = (int(x) for x in parts[2].split(":", 1))
                mnt = parts[4].replace("\\040", " ")
                out.append((mnt, (major << 20) | minor))
    except (OSError, ValueError):
        return []
    return sorted(out, key=lambda m: len(m[0]), reverse=True)


def kernel_dev_of(path: str, mounts: list | None = None) -> int | None:
    real = os.path.realpath(path)
    for mnt, dev in (_mounts() if mounts is None else mounts):
        if real == mnt or real.startswith(mnt.rstrip("/") + "/"):
            return dev
    try:
        st = os.stat(real)
        return (os.major(st.st_dev) << 20) | os.minor(st.st_dev)
    except OSError:
        return None


def verdict(path: str) -> bool | None:
    """Cuarta revisión de L3 (M1): ¿es ese fichero el que instaló un paquete de un repositorio FIRMADO, sin tocar?
    (pkgseal/provenance: su dueño, su resumen contra el manifiesto sellado y la firma de la versión instalada). Un
    binario puesto a mano en la ruta de tpm2-abrmd (sin el paquete) o uno cambiado, no. None: todavía no se sabe (la
    versión nueva de un paquete que pkgseal aún no ha comprobado, o cuyo origen aún no ha dicho el guardián)."""
    try:
        from arx.modules import provenance, snapwrote
        if (seller := snapwrote.program(path, wait=False)) is not False:   # el de un snap, de un editor verificado o aceptado
            return None if seller is None else snapwrote.trusted(seller)
        if not provenance.available():
            return False
        real = os.path.realpath(path)
        pkg = owner_of(path)
        if not pkg:
            return False
        ok = provenance.intact(real, pkg)
        if ok is None:
            return None
        if not ok:
            return False
        if provenance.signed_origin(pkg, installed_only=True)[0]:
            return True
        return None if provenance.origin_unknown(pkg) else False
    except provenance.NoAnswer:   # las listas de dpkg no contestan ahora (una transacción, el tope de recorridos)
        return None
    except Exception:  # noqa: BLE001 - sin poder probarlo, no entra en la lista (con protect.tpm_strict, se niega)
        return False


def signed_intact(path: str) -> bool:
    return verdict(path) is True


def exe_stats() -> dict[str, tuple[int, int, int]]:
    """{ruta: (inodo, st_dev, ctime)} de las rutas de EXES que hay ahora: barato (un stat por ruta), para ver si cambió
    algo (también una escritura en el sitio, que deja el inodo)."""
    out = {}
    for _name, paths in EXES:
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                continue
            out[p] = (st.st_ino, st.st_dev, st.st_ctime_ns)
    return out


def exe_inodes(mounts: list | None = None) -> dict[str, list]:
    """{ruta: [inodo, dispositivo del núcleo, generación]} de las rutas de EXES que hay ahora (siguiendo enlaces).
    rev-gatepin13 (N2): la generación del inodo (la que lee el LSM), abriéndolo para leer; 0 si no la da."""
    mounts = _mounts() if mounts is None else mounts
    out = {}
    for _name, paths in EXES:
        for p in paths:
            got = _ident(p)
            if got is None:
                continue
            dev = kernel_dev_of(p, mounts)
            if dev is not None:
                out[p] = [got[0], dev, got[1]]
    return out


def _ident(path: str) -> tuple[int, int] | None:
    """(inodo, generación) de lo que hay en esa ruta (también /proc/1/exe o /proc/1/fd/N), abierto para leer. None si
    no se abre o si su sistema de ficheros no da la generación (rev-gatepin14, N2): sin ella, un inodo reutilizado no se
    distingue del que pasó, y lo que no se distingue no pasa nunca (lo dice arx doctor: no_generation)."""
    from arx.modules import bpflsm
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        gen = bpflsm.file_generation_or_none(fd)
        return None if gen is None else (os.fstat(fd).st_ino, gen)
    except OSError:
        return None
    finally:
        os.close(fd)


def no_generation() -> list[str]:
    """Las rutas de EXES que hay aquí y cuyo sistema de ficheros no da la generación del inodo (tmpfs, overlayfs): con
    protect.tpm_strict, el núcleo no las deja abrir el TPM (para arx doctor)."""
    from arx.modules import bpflsm
    out = []
    for _name, paths in EXES:
        for p in paths:
            try:
                fd = os.open(p, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
            except OSError:
                continue
            try:
                if bpflsm.file_generation_or_none(fd) is None:
                    out.append(p)
            finally:
                os.close(fd)
    return out


EXECUTOR = ("/usr/lib/systemd/systemd-executor", "/lib/systemd/systemd-executor")


def pid1_held(proc: str = "/proc/1", limit: int = 4096) -> dict[tuple[int, int, int], str]:
    """{(inodo, dispositivo del núcleo, generación): ruta por la que leerlo} de lo que PID 1 sigue usando de EXES
    aunque ya no esté en su ruta: tras una actualización, systemd sigue con su binario de antes y con el systemd-executor
    de antes (lo abre al arrancar con O_PATH|O_CLOEXEC y lanza con él cada servicio) hasta que se re-ejecuta. Cuenta su
    ejecutable (maps y exe) y, de sus descriptores, solo el del ejecutor: su ruta exacta y los flags con que lo abre
    systemd (lo que un servicio deje a PID 1 por FDSTORE o sd_notify no cuenta). Qué es cada uno, por readlink, fdinfo y
    maps; solo lo que ya se sabe que es uno de esos ejecutables se abre para leer (su generación), por la ruta que
    devuelve (/proc/1/exe, /proc/1/fd/N), que es por donde se vuelve a leer su contenido."""
    want = {q for _n, ps in EXES for q in ps}
    out: dict[tuple[int, int], str] = {}
    devs = dict(_mount_ids(f"{proc}/mountinfo"))
    want_flags = 0o10000000 | 0o2000000   # O_PATH | O_CLOEXEC, como los dice fdinfo (los de Linux)
    try:
        fds = os.listdir(f"{proc}/fd")[:limit]
    except OSError:
        fds = []
    for n in fds:
        try:
            target = os.readlink(f"{proc}/fd/{n}")
        except OSError:
            continue
        if target.removesuffix(" (deleted)") not in EXECUTOR:
            continue
        info = {}
        try:
            with open(f"{proc}/fdinfo/{n}", encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    k, _, v = line.partition(":")
                    info[k.strip()] = v.strip()
            ino, mid, flags = int(info["ino"]), int(info["mnt_id"]), int(info["flags"], 8)
        except (OSError, KeyError, ValueError):
            continue
        if flags & ~0o400000 & ~0o100000 != want_flags:   # O_LARGEFILE (aarch64, x86_64) aparte
            continue
        if mid in devs:
            got = _ident(f"{proc}/fd/{n}")
            if got is not None and got[0] == ino:
                out[(ino, devs[mid], got[1])] = f"{proc}/fd/{n}"
    try:
        exe = os.readlink(f"{proc}/exe").removesuffix(" (deleted)")
    except OSError:
        exe = None
    if exe in want:
        try:
            with open(f"{proc}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    parts = line.split(None, 5)
                    if len(parts) == 6 and parts[5].strip().removesuffix(" (deleted)") == exe and ":" in parts[3]:
                        major, minor = (int(x, 16) for x in parts[3].split(":", 1))
                        got = _ident(f"{proc}/exe")
                        if got is not None and got[0] == int(parts[4]):
                            out[(int(parts[4]), (major << 20) | minor, got[1])] = f"{proc}/exe"
                        break
        except (OSError, ValueError):
            pass
    return out


def content_sha(path: str) -> str | None:
    """El sha256 de lo que hay en esa ruta (también /proc/1/exe o /proc/1/fd/N: el inodo al que apuntan), por fsworker;
    None si no se pudo leer."""
    from arx.modules import fsworker
    got = fsworker.file_hash(path, "sha256", follow=True)
    return got.get("hex") if got and not got.get("too_big") else None


def _mount_ids(path: str) -> list[tuple[int, int]]:
    """(id del montaje, dispositivo del superbloque en el formato del núcleo) de un mountinfo."""
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3 and ":" in parts[2]:
                    major, minor = (int(x) for x in parts[2].split(":", 1))
                    out.append((int(parts[0]), (major << 20) | minor))
    except (OSError, ValueError):
        return []
    return out


def origins() -> dict[str, bool]:
    """En el guardián (que puede preguntar a apt): de los dueños de los ejecutables de EXES que hay aquí, de dpkg y de lo
    que su configuración lanza (corevouch), si la versión instalada la sirve un repositorio firmado. Se lo manda al gate, que no lanza
    procesos (provenance.tell_origins)."""
    from arx.modules import corevouch, pkgdb, provenance
    if not provenance.available():
        return {}
    out = {}
    paths = [p for _name, paths in EXES for p in paths]
    if pkgdb.backend() == "dpkg":
        paths += [*corevouch.DPKG, *corevouch.deb_hooks()]
    for p in paths:
        if not os.path.exists(p):
            continue
        try:
            pkg = owner_of(p)
            if pkg and pkg.partition(":")[0] not in out:
                out[pkg.partition(":")[0]] = bool(provenance.signed_origin(pkg, installed_only=True)[0])
        except provenance.NoAnswer:   # dpkg o apt no contestan ahora: de ese, nada (no un «no»)
            continue
    return out



def allowed_exes(report: dict | None = None) -> dict[tuple[int, int, int], str]:
    """{(inodo, dispositivo del núcleo, generación): nombre} de los ejecutables de EXES que hay aquí (siguiendo
    enlaces) y que son, sin tocar, los de un paquete firmado (M1: la ruta sola no basta). Con `report`: «inodes» (las
    rutas de ahora), «allowed» y «unknown» (las que todavía no tienen veredicto), {ruta: [inodo, dispositivo,
    generación]}."""
    mounts = _mounts()
    names = {p: name for name, paths in EXES for p in paths}
    out, allowed, unknown = {}, {}, {}
    inodes = exe_inodes(mounts)
    for p, ident in inodes.items():
        v = verdict(p)
        if v is True:
            out[tuple(ident)] = names[p]
            allowed[p] = list(ident)
        elif v is None:
            unknown[p] = list(ident)
    if report is not None:
        report.update(inodes=inodes, allowed=allowed, unknown=unknown)
    return out


def owner_pkgs() -> list[str]:
    """En el guardián (el vigía del TPM): los paquetes dueños de los ejecutables de EXES que hay aquí, sin arquitectura,
    de una consulta (pkgdb la guarda por generación de dpkg)."""
    from arx.modules import pkgdb
    paths = [p for _n, ps in EXES for p in ps if os.path.exists(p)]
    got = pkgdb.owners(list(dict.fromkeys(q for p in paths for q in (os.path.realpath(p), p))))
    return sorted({v.partition(":")[0] for v in got.values() if v})


_owner_mem: dict = {}   # ruta → su dueño la última vez (una actualización no cambia de dueño)
_list_mem: dict = {}    # (lista, rutas) → (su firma, lo que se decidió)


def _list_has(name: str, paths) -> bool:
    """¿La lista de dpkg `name` (lo que dpkg-query -S diría: «systemd» o «libc6:arm64») tiene alguna de esas rutas?
    Un fichero, sin procesos, y se lee otra vez solo si cambió: el guardián lo pregunta en cada barrido."""
    from arx.modules import pkgdb, statsig
    path = os.path.join(pkgdb.INFO_DIR, name + ".list")
    key, sig = (path, tuple(paths)), statsig.settling_at(path)
    hit = _list_mem.get(key)
    if hit is not None and hit[0] == sig:
        return hit[1]
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8", "surrogateescape")
    except OSError:
        return False
    want = set(paths)
    got = any(line in want for line in text.split("\n"))   # solo «\n» separa, como en pkgdb
    if len(_list_mem) >= 256:
        _list_mem.clear()
    _list_mem[key] = (sig, got)
    return got


def _lists_of(cand: str, info: str):
    """Las listas de ese candidato: la suya tal cual y, solo si no basta, las de sus otras arquitecturas."""
    yield cand
    for q in sorted(glob.glob(os.path.join(info, glob.escape(cand.partition(":")[0]) + ":*.list"))):
        yield os.path.basename(q)[:-len(".list")]


def owner_of(path: str) -> str | None:
    """El paquete dueño de una ruta de EXES, como lo diría dpkg-query -S. Primero sus candidatos (el dueño de la
    última vez y los paquetes cuyo origen dijo el guardián), mirando solo su lista de dpkg: en el gate, una
    actualización no gasta los recorridos de todas las listas que pkgdb permite por minuto (ni espera a que vuelva a
    haberlos). Si no es de ninguno, pkgdb. NoAnswer sube."""
    from arx.modules import pkgdb, provenance
    for p in dict.fromkeys((os.path.realpath(path), path)):   # ya preguntado con la base de paquetes de ahora
        if (kept := pkgdb.kept_owner(p)) is None:
            break
        if kept[0]:
            _owner_mem[path] = kept[0]
            return kept[0]
    else:
        return None
    cands = [c for c in (_owner_mem.get(path),) if c] + list((provenance._told.get("pkgs") or {}))
    seen: set = set()
    for c in cands:
        for n in _lists_of(c, pkgdb.INFO_DIR):
            if n not in seen:
                seen.add(n)
                if _list_has(n, pkgdb.names(path, n)):
                    _owner_mem[path] = n
                    return n
    pkg = provenance.package_of(os.path.realpath(path)) or provenance.package_of(path)
    if pkg:
        _owner_mem[path] = pkg
    return pkg


def holders(skip: set | None = None) -> list[dict]:
    """Procesos con /dev/tpm* abierto ahora: [{pid, comm, exe, ppid}] (sin los de `skip`)."""
    out = []
    want = {os.path.realpath(d) for d in DEVICES} | set(glob.glob("/dev/tpmrm*")) | set(glob.glob("/dev/tpm[0-9]*"))
    for d in glob.glob("/proc/[0-9]*"):
        pid = int(d.rsplit("/", 1)[1])
        if skip and pid in skip:
            continue
        try:
            fds = os.listdir(f"{d}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(f"{d}/fd/{fd}") in want:
                    out.append(_proc(pid))
                    break
            except OSError:
                continue
    return out


def _proc(pid: int) -> dict:
    info = {"pid": pid, "comm": "?", "exe": None, "ppid": None}
    try:
        with open(f"/proc/{pid}/comm", newline="\n") as f:
            info["comm"] = f.read().strip()[:32]
        info["exe"] = os.readlink(f"/proc/{pid}/exe")
        with open(f"/proc/{pid}/stat", newline="\n") as f:
            info["ppid"] = int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return info


def excepted(info: dict, exes: dict | None = None) -> bool:
    """¿Lo dejaría pasar el LSM sin aviso? PID 1, o un hijo de PID 1 con un ejecutable de la lista."""
    if info.get("pid") == 1:
        return True
    if info.get("ppid") != 1 or not info.get("exe"):
        return False
    exes = allowed_exes() if exes is None else exes
    got = _ident(info["exe"])
    return got is not None and (got[0], kernel_dev_of(info["exe"]), got[1]) in exes


def detect() -> list[dict]:
    """Los otros usuarios del TPM de este servidor: [{what, detail, excepted}]. `excepted`: el LSM de Arx lo deja
    pasar también en modo estricto."""
    out = []
    try:
        with open(CRYPTTAB, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and not parts[0].startswith("#") and "tpm2-device" in parts[3]:
                    out.append({"what": "crypttab", "detail": parts[0], "excepted": True})
    except OSError:
        pass
    seen = set()
    for d in UNIT_DIRS:
        for p in sorted(glob.glob(f"{d}/*.service") + glob.glob(f"{d}/*.service.d/*.conf")):
            unit = os.path.basename(p if p.endswith(".service") else os.path.dirname(p))
            if unit in seen:
                continue
            try:
                with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                    text = f.read(256 * 1024)
            except OSError:
                continue
            if _ENC.search(text):
                seen.add(unit)
                out.append({"what": "credentials", "detail": unit.removesuffix(".d"), "excepted": True})
    for name, paths in EXES[6:]:
        if any(os.path.exists(p) for p in paths):
            out.append({"what": "daemon", "detail": name, "excepted": True})
    if glob.glob("/usr/bin/clevis-decrypt-tpm2") or glob.glob("/usr/bin/clevis-encrypt-tpm2"):
        out.append({"what": "clevis", "detail": "clevis (tpm2)", "excepted": False})
    exes = allowed_exes()
    for h in holders(skip={os.getpid()}):
        out.append({"what": "open", "detail": f"{h['comm']} (pid {h['pid']})", "excepted": excepted(h, exes)})
    return out
