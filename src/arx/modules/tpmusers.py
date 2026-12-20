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
        with open(path, encoding="utf-8", errors="replace") as f:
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


def signed_intact(path: str) -> bool:
    """Cuarta revisión de L3 (M1): ¿es ese fichero el que instaló un paquete de un repositorio FIRMADO, sin tocar?
    (pkgseal/provenance: su dueño, su resumen contra el manifiesto sellado y la firma de la versión instalada). Un
    binario puesto a mano en la ruta de tpm2-abrmd (sin el paquete) o uno cambiado, no."""
    try:
        from arx.modules import provenance
        if not provenance.available():
            return False
        real = os.path.realpath(path)
        pkg = provenance.package_of(real) or provenance.package_of(path)
        if not pkg or provenance.intact(real, pkg) is not True:
            return False
        return bool(provenance.signed_origin(pkg, installed_only=True)[0])
    except Exception:  # noqa: BLE001 - sin poder probarlo, no entra en la lista (con protect.tpm_strict, se niega)
        return False


def origins() -> dict[str, bool]:
    """En el guardián (que puede preguntar a apt): de los dueños de los ejecutables de EXES que hay aquí, si la versión
    instalada la sirve un repositorio firmado. Se lo manda al gate, que no lanza procesos (provenance.tell_origins)."""
    from arx.modules import provenance
    if not provenance.available():
        return {}
    out = {}
    for _name, paths in EXES:
        for p in paths:
            if not os.path.exists(p):
                continue
            pkg = provenance.package_of(os.path.realpath(p)) or provenance.package_of(p)
            if pkg and pkg.partition(":")[0] not in out:
                out[pkg.partition(":")[0]] = bool(provenance.signed_origin(pkg, installed_only=True)[0])
    return out


def allowed_exes() -> dict[tuple[int, int], str]:
    """{(inodo, dispositivo del núcleo): nombre} de los ejecutables de EXES que hay aquí (siguiendo enlaces) y que son,
    sin tocar, los de un paquete firmado (M1: la ruta sola no basta)."""
    mounts = _mounts()
    out = {}
    for name, paths in EXES:
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                continue
            if not signed_intact(p):
                continue
            dev = kernel_dev_of(p, mounts)
            if dev is not None:
                out[(st.st_ino, dev)] = name
    return out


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
        with open(f"/proc/{pid}/comm") as f:
            info["comm"] = f.read().strip()[:32]
        info["exe"] = os.readlink(f"/proc/{pid}/exe")
        with open(f"/proc/{pid}/stat") as f:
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
    try:
        st = os.stat(info["exe"])
    except OSError:
        return False
    return (st.st_ino, kernel_dev_of(info["exe"])) in exes


def detect() -> list[dict]:
    """Los otros usuarios del TPM de este servidor: [{what, detail, excepted}]. `excepted`: el LSM de Arx lo deja
    pasar también en modo estricto."""
    out = []
    try:
        with open(CRYPTTAB, encoding="utf-8", errors="replace") as f:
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
                with open(p, encoding="utf-8", errors="replace") as f:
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
