"""0.1.3 · Los guiones de los paquetes instalados: lo que dpkg o rpm ejecutarán como root en la próxima transacción.

dpkg guarda los guiones de cada paquete en /var/lib/dpkg/info y los corre la próxima vez que lo actualice, lo quite o lo
configure (`prerm`, `postrm`, `postinst`…); rpm los guarda en la cabecera del paquete, dentro de su base. Ninguno de los
dos los comprueba. `pkgseal` sella con cada paquete el resumen de sus guiones y los compara: con los del paquete firmado
del que salieron cuando lo tiene (el mismo .deb con el que comprueba el manifiesto; en rpm, la firma de la cabecera) y,
sin él, con los que selló al instalarse. Aquí está la lectura; el juicio y el sello, en pkgseal."""
from __future__ import annotations

import hashlib
import os
import stat

INFO = "/var/lib/dpkg/info"
# lo que dpkg (y dpkg-reconfigure, `config`) ejecuta o interpreta de un paquete ya instalado
NAMES = ("preinst", "postinst", "prerm", "postrm", "config", "triggers")
MAX_SCRIPT = 16 * 1024 * 1024
NOT_FILE, UNREADABLE = "not a regular file", "unreadable"
SEAL_KEY = "*:scripts"     # el registro de pkgseal que no es de un paquete: rpm entero, y lo quitado sin purgar


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _one(path: str) -> str | None:
    """El resumen de un guion; None si no está. Un enlace o un dispositivo no son lo que dpkg escribe: se dice."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        return NOT_FILE if os.path.islink(path) else UNREADABLE
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return NOT_FILE
        h, left = hashlib.sha256(), MAX_SCRIPT
        while left > 0:
            b = os.read(fd, min(left, 1 << 18))
            if not b:
                return h.hexdigest()
            h.update(b)
            left -= len(b)
        return UNREADABLE
    except OSError:
        return UNREADABLE
    finally:
        os.close(fd)


def present(info: str | None = None) -> dict[str, dict[str, str]]:
    """{«paquete» o «paquete:arq»: {guion: ruta}} de lo que hay en la carpeta de dpkg, con una sola lectura."""
    out: dict[str, dict[str, str]] = {}
    base = info or INFO
    try:
        names = os.listdir(base)
    except OSError:
        return out
    for n in names:
        pkg, dot, what = n.rpartition(".")
        if dot and what in NAMES:
            out.setdefault(pkg, {})[what] = f"{base}/{n}"
    return out


def installed(name: str, arch: str, here: dict | None = None, info: str | None = None) -> dict[str, str]:
    """{guion: sha256} de un paquete instalado. dpkg usa el nombre con arquitectura solo en los `Multi-Arch: same`."""
    here = present(info) if here is None else here
    files = here.get(f"{name}:{arch}") or here.get(name) or {}
    out = {}
    for what, path in files.items():
        d = _one(path)
        if d is not None:
            out[what] = d
    return out


def signature(info: str | None = None) -> str | None:
    """Identidad barata de los guiones de dpkg (inodo, tamaño y fechas): una edición en el sitio no cambia ni `status` ni
    la fecha de la carpeta. None si no hay carpeta."""
    h = hashlib.sha256()
    n = 0
    try:
        with os.scandir(info or INFO) as it:
            rows = []
            for e in it:
                if e.name.rpartition(".")[2] in NAMES:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    rows.append(f"{e.name}|{st.st_ino}|{st.st_size}|{st.st_mtime_ns}|{st.st_ctime_ns}|{st.st_mode}")
    except OSError:
        return None
    for r in sorted(rows):
        h.update(r.encode("utf-8", "surrogateescape") + b"\n")
        n += 1
    return f"{n}|{h.hexdigest()}"


def differ(old: dict, new: dict) -> list[str]:
    return sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))


def state_of(scr: dict) -> str:
    """El resumen de un conjunto de guiones (para la lista de lo aceptado: vale para ese contenido y no otro)."""
    return digest(os.fsencode("\n".join(f"{k}={scr[k]}" for k in sorted(scr))))[:24]


# ── rpm ──────────────────────────────────────────────────────────────────────
def rpm_sweep(before: dict, certs: list) -> tuple[dict, list[dict]] | None:
    """({nevra: {"d": resumen de sus guiones, "s": firma comprobada}}, lo que no cuadra) de los paquetes de rpm con
    guiones, o sin ellos; None si la base no contesta. Los guiones van en la parte de la cabecera que firma el
    repositorio, así que una firma que cuadra los prueba; una etiqueta de guion fuera de esa parte no la puso rpm."""
    from arx.modules import rpmdb, rpmtrust
    db = rpmdb.db()
    if db is None:
        return None
    pinned = rpmtrust._pinned_ids(certs)
    now: dict[str, dict] = {}
    bad: list[dict] = []
    works: set[str] = set()

    def run(con):
        for (hnum,) in con.execute("SELECT hnum FROM Packages").fetchall():
            h = db._header(con, hnum)
            if h is None or h.name in ("", "gpg-pubkey"):
                continue
            nevra = f"{h.name}-{h.evr()}.{h.str('ARCH') or ''}"
            d, outside = h.scripts_digest()
            ok = rpmtrust.header_verified(h, certs) is not None
            while nevra in now:       # dos iguales no caben en la base: la segunda se juzga aparte
                nevra += "+"
            now[nevra] = {"d": d, **({"s": 1} if ok else {})}
            old = before.get(nevra) or {}
            signer = (h.signer() or "").lower()
            if ok:
                works.add(signer)
            why = None
            if outside:
                why = "outside"
            elif not ok and signer in pinned:
                why = "forged"
            elif not ok and old and old.get("d") != d:
                why = "changed"
            if why:
                bad.append({"pkg": h.name, "nevra": nevra, "why": why, "d": d, "by": signer,
                            "moved": bool(old) and old.get("d") != d})
        return True
    if not db._query(run):
        return None
    out = []
    for b in bad:
        # una firma que Arx no sabe comprobar (un algoritmo antiguo) no es una que no cuadra: solo cuenta la de una llave
        # con la que Arx sí ha comprobado otros paquetes en esta misma pasada
        if b["why"] == "forged" and b["by"] not in works:
            if not b["moved"]:
                continue
            b["why"] = "changed"
        if b["nevra"] in before:      # lo sellado sigue siendo lo de antes, para seguir diciéndolo
            now[b["nevra"]] = dict(before[b["nevra"]])
        out.append({k: b[k] for k in ("pkg", "nevra", "why", "d")})
    return now, out
