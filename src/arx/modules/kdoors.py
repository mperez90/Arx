"""Arx · kdoors: los módulos que el núcleo carga solo porque alguien los pide (0.1.2)

Abrir un socket de una familia poco usada, elegir un algoritmo o poner una regla hace que el núcleo busque el módulo que
lo atiende y lo cargue, lo pida quien lo pida. Dos cosas, ninguna cambia nada por su cuenta:

  · **Propuesta** (`arx proposals`, `modblock:…`): el núcleo EN MARCHA tiene sin arreglar un fallo conocido que se
    alcanza por uno de esos módulos, y este servidor no lo usa. Se propone no cargarlo a demanda (un fichero de Arx en
    /etc/modprobe.d), con lo que dejaría de funcionar y cómo se deshace. El arreglo de verdad es la actualización
    del núcleo y reiniciar: con ella puesta, Arx dice que el bloqueo ya no hace falta.
  · **Aviso**: una cuenta que no es root hizo cargar un módulo que en este servidor no se había cargado nunca: quién,
    con qué programa y por qué vía (lo apunta modguard en `kernel_module_request`). O alguien pidió uno de los bloqueados.

Qué está arreglado lo dice cada distribución, con sus parches retroportados (kdoors_data, con su fecha; lo rehace
tools/kdoors/refresh.py): la versión que se compara es la del núcleo en marcha, que la dice él mismo, no la del paquete
instalado. De un núcleo que no está en la tabla (otra distribución, uno compilado en casa) o con un parche en vivo
cargado no se afirma nada: sin propuesta.

Un módulo se da por usado si está cargado, si la base de Arx lo vio cargado alguna vez, o si hay instalado algo que lo
usa (un IPsec, un nodo de Kubernetes…). Entonces, o si va dentro del núcleo, la propuesta dice por qué no se puede.
"""
from __future__ import annotations

import fnmatch
import glob
import os
import re
import subprocess
import time
from typing import NamedTuple

from arx import config, runcmd
from arx.i18n import N_, tr
from arx.modules.kdoors_data import FIXED
from arx.textio import textlines

PREFIX = "modblock:"
DROPIN = "/etc/modprobe.d/arx-modblock.conf"
MODPROBE_DIRS = ("/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d",
                 "/lib/modprobe.d")
MODULES_DIR = "/lib/modules"
SYS_MODULE = "/sys/module"
PROC = "/proc"
LIVEPATCH = "/sys/kernel/livepatch"
LIVEPATCH_MODULES = ("kcare", "kpatch", "ksplice")
CMD_TIMEOUT_S = 15
LATE_S = 30.0            # lo que puede tardar modprobe en acabar de cargar lo que se pidió
MAX_CACHE = 1024


class Door(NamedTuple):
    """Unos módulos que se cargan a demanda y los fallos conocidos que se alcanzan por ellos."""
    cves: tuple[str, ...]
    modules: tuple[str, ...]         # el primero, el que se nombra
    title: str
    breaks: str                      # lo que deja de funcionar sin él
    users: tuple[str, ...]           # rutas (glob): lo que lo usa, si está instalado
    by_name: bool = False            # el núcleo lo pide por su nombre: `blacklist` no lo para, solo `install`
    userns: bool = False             # una cuenta normal solo llega con un espacio de nombres de usuario
    covers: tuple[str, ...] = ()     # otras puertas que quedan cerradas con esta


_IPSEC = ("/usr/sbin/ipsec", "/usr/sbin/swanctl", "/usr/sbin/charon-systemd", "/usr/lib/ipsec/charon",
          "/usr/libexec/ipsec/pluto", "/usr/libexec/strongswan/charon", "/usr/sbin/racoon", "/usr/sbin/iked",
          # el cifrado entre nodos de Docker Swarm (redes overlay «encrypted») y de varios CNI es IPsec del núcleo
          "/var/lib/docker/swarm/certificates", "/var/lib/kubelet/config.yaml", "/var/lib/rancher/k3s/server",
          "/var/lib/rancher/k3s/agent")
DOORS: dict[str, Door] = {
    "af-alg": Door(
        ("CVE-2025-39964",), ("af_alg", "algif_aead", "algif_hash", "algif_rng", "algif_skcipher"),
        N_("the kernel's cryptography for programs (AF_ALG)"),
        N_("programs that ask the kernel to encrypt for them (AF_ALG): iwd, the kcapi tools, some cryptsetup formats "
           "(TrueCrypt, BitLocker) and OpenSSL's afalg engine; LUKS disks, TLS and SSH do not use it"),
        ("/usr/libexec/iwd", "/usr/lib/iwd/iwd", "/usr/bin/kcapi*", "/usr/libexec/bluetooth/bluetooth-meshd"),
        by_name=True, covers=("algif-aead",)),
    "algif-aead": Door(
        ("CVE-2026-31431",), ("algif_aead",),
        N_("authenticated encryption by the kernel for programs (AF_ALG, aead)"),
        N_("programs that ask the kernel for authenticated encryption (AF_ALG, aead): the kcapi tools and little else; "
           "LUKS disks, TLS and SSH do not use it"),
        ("/usr/bin/kcapi*",), by_name=True),
    "esp": Door(
        ("CVE-2026-43284", "CVE-2026-46300"), ("esp4", "esp6"),
        N_("IPsec encryption (ESP)"),
        N_("IPsec tunnels (strongSwan, Libreswan) and the encrypted networks of Docker Swarm and of some Kubernetes "
           "networks; WireGuard and OpenVPN do not use it"),
        _IPSEC, userns=True),
    "rxrpc": Door(
        ("CVE-2026-43500",), ("rxrpc",),
        N_("the network protocol of AFS (RxRPC)"),
        N_("the kernel's own AFS client (kafs); OpenAFS brings its own"),
        ("/etc/kafs", "/usr/libexec/kafs*", "/usr/sbin/kafs*")),
    "ebt-snat": Door(
        ("CVE-2026-53266",), ("ebt_snat",),
        N_("source address rewriting on bridges (ebtables snat)"),
        N_("ebtables rules with the snat target, which some libvirt filters use; nftables and iptables do not"),
        ("/etc/libvirt/nwfilter/*mac*snat*",), by_name=True, userns=True),
}
# lo que se carga a demanda por usar contenedores sin root, túneles o el cortafuegos: raro, pero corriente
COMMON = frozenset({"overlay", "fuse", "tun", "tap", "veth", "bridge", "br_netfilter", "llc", "stp", "vxlan", "tls",
                    "ip_tables", "ip6_tables", "iptable_nat", "iptable_filter", "iptable_mangle", "ip6table_nat",
                    "ip6table_filter", "x_tables", "loop", "squashfs", "erofs", "autofs4", "binfmt_misc", "cuse"})
# familias de red por su número (net-pf-N), las que tienen módulo propio
FAMILIES = {3: "AX25", 4: "IPX", 5: "AppleTalk", 6: "NET/ROM", 8: "ATMPVC", 9: "X25", 11: "ROSE", 12: "DECnet",
            15: "PF_KEY", 17: "PACKET", 20: "ATMSVC", 21: "RDS", 23: "IrDA", 24: "PPPoX", 26: "LLC", 27: "InfiniBand",
            28: "MPLS", 29: "CAN", 30: "TIPC", 31: "Bluetooth", 32: "IUCV", 33: "RxRPC", 34: "mISDN", 35: "Phonet",
            36: "IEEE 802.15.4", 37: "CAIF", 38: "AF_ALG", 39: "NFC", 40: "VSOCK", 41: "KCM", 42: "QIPCRTR",
            43: "SMC", 44: "XDP", 45: "MCTP"}


def _read(path: str, limit: int = 1 << 20) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit)
    except OSError:
        return None


def _norm(name: str) -> str:
    """El nombre de un módulo como lo da /proc/modules: para modprobe, `-` y `_` son lo mismo."""
    return str(name).strip().replace("-", "_")


# ── el núcleo en marcha ──────────────────────────────────────────────────────
class Kernel(NamedTuple):
    dist: str            # la tabla de kdoors_data
    branch: str          # la fila: rama (Debian), núcleo base (Ubuntu), versión mayor (EL)
    sub: str | None      # variante (Ubuntu) o versión menor (EL)
    version: str         # lo que se compara
    text: str            # lo que se enseña


def live_patched() -> bool:
    """Un parche en vivo (kpatch, Livepatch de Canonical, KernelCare) arregla sin cambiar la versión: no se sabe."""
    try:
        if os.listdir(LIVEPATCH):
            return True
    except OSError:
        pass
    try:
        return any(m.startswith(LIVEPATCH_MODULES) for m in os.listdir(SYS_MODULE))
    except OSError:
        return False


def parse_kernel(release: str, build: str, signature: str, os_id: str) -> Kernel | None:
    """La versión del paquete del núcleo que CORRE, por lo que él dice de sí mismo (uname -r, uname -v y, en Ubuntu,
    /proc/version_signature). None: no es de una distribución de la tabla, o no lo dice."""
    m = re.match(r"Ubuntu (\d+\.\d+\.\d+)-(\d+\.\d+)(?:~\S+?)?-([a-z]+)(?:-64k)?(?:\s|$)", signature or "")
    if m:
        return Kernel("ubuntu", m.group(1), m.group(3), m.group(2), f"{m.group(1)}-{m.group(2)}-{m.group(3)}")
    m = re.search(r"\bDebian ((\d+\.\d+)\.\d+-\d\S*)", build or "")
    if m and os_id == "debian":
        return Kernel("debian", m.group(2), None, m.group(1).split("~")[0], m.group(1))
    m = re.match(r"(\d+\.\d+\.\d+-[\d.]+)\.el(\d+)_(\d+)(?:[._]|$)", release or "")
    if m and os_id in ("rhel", "rocky", "almalinux"):
        return Kernel("almalinux" if os_id == "almalinux" else "el", m.group(2), m.group(3), m.group(1), release)
    return None


def running() -> Kernel | None:
    from arx.modules import vulns
    if live_patched():
        return None
    u = os.uname()
    return parse_kernel(u.release, u.version, (_read(f"{PROC}/version_signature", 512) or "").strip(),
                        vulns.os_release().get("ID", ""))


def _nums(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text))


def fixed_in(cve: str, k: Kernel | None) -> str | None:
    """La versión que arregla `cve` para el núcleo `k`, si `k` es anterior a ella; None si ya la lleva o no se sabe.
    Una rama que la distribución dejó sin arreglar (un HWE retirado, una versión menor sin soporte) se compara con la
    siguiente que sí lo tiene; una anterior a todas las de la tabla, o posterior, no se afirma."""
    if k is None:
        return None
    from arx.modules import pkgver
    rows = (FIXED.get(cve) or {}).get(k.dist) or {}
    if k.dist in ("el", "almalinux"):
        minors = rows.get(k.branch) or {}
        later = sorted((int(m) for m in minors if int(m) >= int(k.sub or 0)))
        if not later:
            return None
        fix = minors[str(later[0])]
        return f"{fix}.el{k.branch}_{later[0]}" if pkgver.rpm_cmp(k.version, fix) < 0 else None
    branches = sorted(rows, key=_nums)
    if k.dist == "ubuntu":
        branches = [r for r in branches if k.sub in rows[r]]
    if not branches or _nums(k.branch) < _nums(branches[0]):
        return None
    later = [r for r in branches if _nums(r) >= _nums(k.branch)]
    if not later:
        return None
    row = later[0]
    if k.dist == "ubuntu":
        fix = rows[row][k.sub]
        old = row != k.branch or _nums(k.version) < _nums(fix)
        return f"{row}-{fix}" if old else None
    return rows[row] if pkgver.dpkg_cmp(k.version, rows[row]) < 0 else None


# ── los módulos ──────────────────────────────────────────────────────────────
_files: dict = {}


def _release_dir() -> str:
    return os.path.join(MODULES_DIR, os.uname().release)


def _listed(name: str) -> frozenset:
    """Los módulos de modules.dep (se pueden cargar) o de modules.builtin (van dentro) del núcleo en marcha."""
    path = os.path.join(_release_dir(), name)
    try:
        st = os.stat(path)
        key = (path, st.st_mtime_ns, st.st_size)
    except OSError:
        return frozenset()
    if _files.get(name, (None, None))[0] != key:
        found = re.findall(r"^\S*?([^/\s:]+)\.ko(?:\.(?:xz|zst|gz))?(?::|\s*$)", _read(path, 16 << 20) or "", re.M)
        _files[name] = (key, frozenset(_norm(m) for m in found))
    return _files[name][1]


def is_builtin(module: str) -> bool:
    return _norm(module) in _listed("modules.builtin")


def is_loadable(module: str) -> bool:
    return _norm(module) in _listed("modules.dep")


def is_loaded(module: str) -> bool:
    return os.path.exists(os.path.join(SYS_MODULE, _norm(module), "initstate"))


def _config_lines() -> list[tuple[str, list[str]]]:
    """[(fichero, palabras)] de la configuración de modprobe: el de /etc tapa al del mismo nombre de /usr/lib."""
    files: dict[str, str] = {}
    for d in MODPROBE_DIRS:
        for p in sorted(glob.glob(os.path.join(d, "*.conf"))):
            files.setdefault(os.path.basename(p), p)
    out = []
    for name in sorted(files):
        for line in textlines(_read(files[name]) or ""):
            words = line.split("#", 1)[0].split()
            if len(words) >= 2:
                out.append((files[name], words))
    return out


def closed_by(door: Door) -> str | None:
    """El fichero (de Arx, del operador o de la distribución) que ya impide cargar a demanda todos sus módulos."""
    shut: dict[str, str] = {}
    for path, words in _config_lines():
        mod = _norm(words[1])
        if words[0] == "install" and len(words) >= 3 and os.path.basename(words[2]) in ("false", "true"):
            shut.setdefault(mod, path)
        elif words[0] == "blacklist" and not door.by_name:
            shut.setdefault(mod, path)
    there = [m for m in door.modules if is_loadable(m)]
    return shut[there[0]] if there and all(m in shut for m in there) else None


def _userns_allowed() -> bool:
    """¿Puede una cuenta normal crear un espacio de nombres de usuario?"""
    from arx.modules import hardening
    return hardening.sysctl("user.max_user_namespaces") != "0" and \
        hardening.sysctl("kernel.unprivileged_userns_clone") != "0"


def _known() -> set[str]:
    """Los módulos que la base de Arx vio cargados en este servidor (o que el operador aceptó)."""
    from arx.modules import baseline
    return set(((baseline.load() or {}).get("sets") or {}).get("kernel_modules") or ())


def in_use(door: Door) -> str | None:
    """Por qué se da por usado, o None."""
    for m in door.modules:
        if is_loaded(m):
            return tr("{m} is loaded now: something here uses it", m=m)
    known = _known()
    for m in door.modules:
        if m in known:
            return tr("{m} has been loaded on this server before: something here uses it", m=m)
    for pattern in door.users:
        hit = sorted(glob.glob(pattern))
        if hit:
            return tr("{p} is installed here and may need it", p=hit[0])
    return None


def open_doors() -> list[dict]:
    """Las puertas del núcleo en marcha con un fallo sin arreglar que se alcanza por un módulo que se carga a demanda:
    {id, door, cves: [(CVE, versión que lo arregla)], builtin, used}. Sin las que ya están cerradas."""
    k = running()
    if k is None:
        return []
    out = []
    for did, door in DOORS.items():
        cves = [(c, v) for c in door.cves if (v := fixed_in(c, k))]
        if not cves or (door.userns and not _userns_allowed()):
            continue
        inside = [m for m in door.modules if is_builtin(m)]
        if not inside and (not any(is_loadable(m) for m in door.modules) or closed_by(door)):
            continue                                       # este núcleo no lo trae, o ya está cerrada
        if any(did in DOORS[o["id"]].covers and not o["builtin"] for o in out):
            continue
        out.append({"id": did, "door": door, "cves": cves, "builtin": inside, "used": in_use(door)})
    return out


def known_kernel() -> bool:
    """¿Se puede decir algo del núcleo en marcha?"""
    k = running()
    return k is not None and any(k.dist in by for by in FIXED.values())


# ── la propuesta ─────────────────────────────────────────────────────────────
def _state() -> dict:
    from arx.modules import hardening
    got = (config.read_json(hardening._state_path(), {}) or {}).get("modblock")
    return {d: e for d, e in got.items() if d in DOORS and isinstance(e, dict)} if isinstance(got, dict) else {}


def _dropin_text(doors) -> str:
    lines = ["# Arx: modules you approved not to load on demand (arx proposals). Undo: arx undo modblock:<name>"]
    for did in sorted(doors):
        lines.append(f"# {PREFIX}{did}: {', '.join(DOORS[did].cves)}")
        lines += [f"install {m} /bin/false" for m in DOORS[did].modules]
    return "\n".join(lines) + "\n"


def _blocked(o: dict) -> str | None:
    if o["builtin"]:
        return tr("{m} is built into this kernel, not a module: only the update closes it", m=o["builtin"][0])
    return o["used"]


def proposals() -> list[dict]:
    out = []
    done = _state()
    k = running()
    for o in open_doors():
        if o["id"] in done:
            continue
        door, cves = o["door"], ", ".join(c for c, _v in o["cves"])
        fix = o["cves"][-1][1]
        out.append({
            "id": PREFIX + o["id"], "kind": "hardening",
            "title": tr("do not load {what} on demand ({m})", what=tr(door.title), m=", ".join(door.modules[:2]) + (
                " …" if len(door.modules) > 2 else "")),
            "why": tr("the running kernel ({k}) has a known flaw that any account reaches through it ({cves}); it is "
                      "fixed in {fix}", k=k.text if k else "?", cves=cves, fix=fix),
            "notes": [tr("what changes: {f} gets «install {m} /bin/false» for: {mods}. It works at once, without a "
                         "reboot", f=DROPIN, m="<module>", mods=", ".join(door.modules)),
                      tr("what stops working: {what}", what=tr(door.breaks)),
                      tr("the fix is your distribution's kernel update and a reboot; then this is no longer needed"),
                      tr("undo: arx undo {pid}", pid=PREFIX + o["id"])],
            "blocked": _blocked(o)})
    return out


def applied() -> list[str]:
    return [PREFIX + d for d in sorted(_state())]


def owns(pid: str) -> bool:
    return str(pid).startswith(PREFIX)


def status(pid: str) -> str | None:
    """De una aplicada: si el núcleo en marcha ya lleva el arreglo, no hace falta."""
    door = DOORS.get(str(pid).removeprefix(PREFIX))
    k = running()
    if door is None or k is None or any(fixed_in(c, k) for c in door.cves):
        return None
    return tr("the running kernel ({k}) already has the fix: you can undo it", k=k.text)


def _write(doors) -> bool:
    from arx.modules import integrity, safepath
    if not doors:
        integrity.retire_own(DROPIN)          # antes de borrar: su desaparición no es un aviso
        try:
            os.unlink(DROPIN)
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return True
    text = _dropin_text(doors)
    integrity.register_own(DROPIN, text)      # antes de escribir: el aviso inmediato ya lo ve como de Arx
    owner = (0, 0) if hasattr(os, "geteuid") and os.geteuid() == 0 else None
    return safepath.replace_file(DROPIN, text.encode(), 0o644, owner=owner) == "ok"


def _takes(module: str) -> bool:
    """¿Dice modprobe que ese módulo ya no se carga? (`-n -v` enseña lo que haría, sin hacerlo)."""
    try:
        r = runcmd.run(["modprobe", "-n", "-v", module], capture_output=True, text=True, errors="replace",
                       timeout=CMD_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return "install /bin/false" in (r.stdout or "")


def apply(pid: str) -> str:
    from arx.modules import hardening, response
    did = str(pid).removeprefix(PREFIX)
    if did not in DOORS:
        return tr("unknown proposal {pid}", pid=pid)
    with config.locked("hardening"):
        done = _state()
        if did in done:
            return tr("proposal {pid} is already applied", pid=pid)
        o = next((x for x in open_doors() if x["id"] == did), None)
        if o is None:
            return tr("not applied: this kernel has nothing open there, or it is closed already")
        if (why := _blocked(o)):
            return tr("not applied: {why}", why=why)
        there = [m for m in DOORS[did].modules if is_loadable(m)]
        if not _write({*done, did}) or not all(_takes(m) for m in there):
            _write(set(done))
            return tr("not applied: modprobe did not take {f}. It was left as it was", f=DROPIN)
        st = config.read_json(hardening._state_path(), {}) or {}
        st["modblock"] = {**done, did: {"at": time.time(), "cves": [c for c, _v in o["cves"]]}}
        config.write_json(hardening._state_path(), st)
    response.record({"kind": "proposal_applied", "detail": ", ".join(DOORS[did].modules), "result": DROPIN})
    return tr("done: {mods} will not be loaded on demand, now and after every reboot. Undo with:  arx undo {pid}",
              mods=", ".join(there), pid=pid)


def revert(pid: str) -> str:
    from arx.modules import hardening, response
    did = str(pid).removeprefix(PREFIX)
    with config.locked("hardening"):
        done = _state()
        if did not in done:
            return tr("proposal {pid} is not applied", pid=pid)
        left = {d: e for d, e in done.items() if d != did}
        if not _write(set(left)):
            return tr("could not undo {pid}: {f} could not be written", pid=pid, f=DROPIN)
        st = config.read_json(hardening._state_path(), {}) or {}
        st["modblock"] = left
        config.write_json(hardening._state_path(), st)
    response.record({"kind": "proposal_reverted", "detail": ", ".join(DOORS[did].modules)})
    return tr("undone: {mods} load on demand again", mods=", ".join(DOORS[did].modules))


def score_item() -> dict | None:
    """Para la puntuación de endurecimiento: (¿bien?, el arreglo, la propuesta). None si de este núcleo no se sabe."""
    if not known_kernel():
        return None
    found = open_doors()
    if not found:
        return {"ok": True, "fix": "", "proposal": None}
    fix = tr("update the kernel and reboot (it fixes {cves})", cves=", ".join(c for o in found for c, _v in o["cves"]))
    pid = next((PREFIX + o["id"] for o in found if not _blocked(o)), None)
    return {"ok": False, "fix": fix + (tr("  ·  meanwhile:  arx proposals apply {pid}", pid=pid) if pid else ""),
            "proposal": pid}


# ── quién hizo cargar qué ────────────────────────────────────────────────────
_aliases: dict[tuple, tuple[str, ...]] = {}
_told: set[str] = set()                # módulos ya contados con quién los pidió: el repaso no los repite sin él
_late: list[tuple[float, dict]] = []   # pedidos cuyo módulo aún no ha terminado de cargar


def modules_of(alias: str) -> tuple[str, ...]:
    """Los módulos que atienden un alias (net-pf-21 → rds), como los busca modprobe: modules.alias, o por su nombre."""
    key = (os.uname().release, alias)
    if key in _aliases:
        return _aliases[key]
    want, name = alias.replace("_", "-"), _norm(alias)
    out = {name} if name in _listed("modules.dep") else set()
    head = re.split(r"[-:_*?\[]", alias, maxsplit=1)[0]
    try:
        with open(os.path.join(_release_dir(), "modules.alias"), encoding="ascii", errors="replace",
                  newline="\n") as f:
            for line in f:
                if not line.startswith(("alias " + head, "alias *")):
                    continue
                words = line.split()
                if len(words) == 3 and fnmatch.fnmatchcase(want, words[1].replace("_", "-")):
                    out.add(_norm(words[2]))
    except OSError:
        pass
    if len(_aliases) >= MAX_CACHE:
        _aliases.clear()
    _aliases[key] = tuple(sorted(out))
    return _aliases[key]


def way(alias: str) -> str:
    """Por qué vía se pidió, dicho para una persona."""
    m = re.match(r"net-pf-(\d+)(?:-proto-(\d+))?", alias)
    if m and m.group(2):
        return tr("opening a socket of protocol {p} (family {f})", p=m.group(2), f=m.group(1))
    if m:
        n = int(m.group(1))
        return tr("opening a socket of family {f}", f=FAMILIES.get(n, n))
    if alias.startswith("algif-"):
        return tr("asking the kernel to encrypt (AF_ALG, {t})", t=alias.removeprefix("algif-"))
    return tr("asking for «{alias}»", alias=alias)


def _who(e: dict) -> tuple[str, dict]:
    place = tr("a session of {user}", user=e.get("user") or e.get("session_uid")) \
        if e.get("session_uid") is not None else e.get("unit") or None
    name = e.get("user") or tr("uid {uid}", uid=e.get("uid"))
    who = tr("{user}, with {comm} (pid {pid})", user=name, comm=e.get("comm") or e.get("exe") or "?", pid=e.get("pid"))
    target = {"pid": e.get("pid"), "exe": e.get("exe"), "comm": e.get("comm"), "uid": e.get("uid"),
              "user": e.get("user"), "unit": e.get("unit"), "alias": e.get("alias")}
    return who + (f" · {place}" if place else ""), target


def _blocked_modules() -> dict[str, str]:
    return {m: d for d in _state() for m in DOORS[d].modules}


def findings(events: list[dict], now: float | None = None) -> list[dict]:
    """De las peticiones que apuntó modguard: lo bloqueado que alguien pide, y lo que hizo cargar una cuenta que no es
    root y aquí no se había cargado nunca."""
    from arx.modules import sensors
    now = time.monotonic() if now is None else now
    out: list[dict] = []
    if not events:
        return out
    shut, known = _blocked_modules(), None
    for e in events:
        who, target = _who(e)
        alias = e.get("alias")
        if alias is None:
            out.append({"sev": "med", "kind": "kernel_module_request",
                        "detail": tr("{who} asked the kernel for {n} more modules at once", who=who, n=e.get("n")),
                        "why": tr("a program asks for the one it needs; going through a list is looking for what this "
                                  "kernel has"),
                        "target": target, "fp_key": f"kernel_module_request|many|{e.get('uid')}|{e.get('comm')}"})
            continue
        mods = modules_of(alias)
        hit = next((m for m in mods if m in shut), None)
        if hit:
            pid = PREFIX + shut[hit]
            root = e.get("uid") == 0
            out.append({"sev": "low" if root else "high", "kind": "kernel_module_request",
                        "detail": tr("{who} asked for the module {m}, which you chose not to load on demand ({way})",
                                     who=who, m=hit, way=way(alias)),
                        "why": tr("if something of yours needs it:  arx undo {pid}", pid=pid) if root else
                        tr("nothing on this server used it when you closed it ({cves}); if it is yours:  arx undo "
                           "{pid}", cves=", ".join(DOORS[shut[hit]].cves), pid=pid),
                        "target": {**target, "module": hit},
                        "fp_key": f"kernel_module_request|{hit}|{e.get('uid')}"})
            continue
        if e.get("uid") in (0, None):
            continue
        known = _known() if known is None else known
        new = [m for m in mods if m not in known and not m.startswith(sensors._NETFILTER)
               and m not in sensors.ARX_AUTOLOADED]
        for m in new:
            if not is_loaded(m):
                if not is_builtin(m) and not e.get("again"):
                    _late.append((now, {**e, "again": True}))
                    del _late[:-256]
                    break
                continue
            out.append(_loaded_finding(m, alias, who, target))
            _told.add(m)
    return out


def _loaded_finding(m: str, alias: str, who: str, target: dict) -> dict:
    from arx.modules import modguard
    k = running()
    cves = [c for d in DOORS.values() if m in d.modules for c in d.cves if fixed_in(c, k)]
    sev = "high" if cves else "low" if m in COMMON or not modguard.PROTO_ALIAS.match(alias) else "med"
    why = tr("the running kernel has a known flaw in that module ({cves}): update it and reboot; meanwhile:  arx "
             "proposals", cves=", ".join(cves)) if cves else \
        tr("the kernel loads a module for whoever asks, and the rare ones are where most local flaws are; if it is "
           "yours, accept it")
    return {"sev": sev, "kind": "kernel_module_new",
            "detail": tr("{who} made the kernel load {m}, never loaded on this server before ({way})", who=who, m=m,
                         way=way(alias)),
            "why": why, "target": {**target, "module": m, "cves": cves}, "set": "kernel_modules", "item": m,
            "fp_key": f"kernel_module_new|{m}|{target.get('uid')}"}


def sweep(now: float | None = None) -> list[dict]:
    """En cada barrido: lo pedido hace un momento cuyo módulo no había terminado de cargar."""
    now = time.monotonic() if now is None else now
    if not _late:
        return []
    waiting, _late[:] = list(_late), []
    out = []
    for at, e in waiting:
        got = findings([e], now)
        out += got
        if not got and 0 <= now - at < LATE_S:
            _late.append((at, e))
    return out


def told(module: str) -> bool:
    return module in _told
