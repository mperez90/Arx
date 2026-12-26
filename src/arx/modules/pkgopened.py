"""0.1.3: el paquete de Arx que dpkg instala es el mismo que se comprobó.

dpkg abre el .deb por su ruta más de una vez (el gancho lo mira, luego los guiones, luego los ficheros). Al aprobarlo en el
gancho se apunta lo que traía esa copia de una sola lectura (upgrade_permit.snapshot): su versión, los resúmenes de sus
guiones y los de sus ficheros, con una firma de la llave de los permisos y el dpkg que preguntó. Después se compara:
· el prerm del Arx instalado, los guiones ya sacados (tmp.ci) antes de que corra ninguno (`control`);
· su postrm, los ficheros ya puestos, cuando dpkg aún puede deshacer (`sums`, con sha256sum: sin Arx por medio);
· el postinst, la lista de lo instalado, y el registro de lo que se deshizo (`after`).
Sin una aprobación apuntada (el gancho no llegó a contestar), se decide como siempre con la versión que dpkg sacó."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import stat
import tarfile
import time
from pathlib import Path

from arx import config, obstime, runcmd
from arx.i18n import tr
from arx.modules import upgrade_permit as up

BOOK = "package-opened.json"
SUMS = "package-files"        # + «.<pid de dpkg>»: uno por operación. Lo lee el postrm: «sha256  ruta»
MISMATCH = "package-mismatch"  # lo escribe el postrm: las rutas que no cuadraron
TTL_S = 3600
KEEP = 8
MAX_TAR = 256 * 1024 * 1024
MAX_SCRIPT = 4 * 1024 * 1024


def _file(name: str) -> str | None:
    d = config.run_dir()
    return os.path.join(str(d), name) if d else None


def _mac(items: list) -> str:
    body = json.dumps(["opened", items], sort_keys=True).encode()
    return hmac.new(up._key(), body, hashlib.sha256).hexdigest()


def _name(n: str) -> str:
    n = n[2:] if n.startswith("./") else n
    return n.strip("/") if n != "." else ""


def _tar(snap, what: str, run) -> list[tuple[str, str | None]] | None:
    """[(ruta, sha256 si es un fichero normal)] de lo que dpkg-deb, que es quien lo abre para dpkg, saca de esa copia."""
    extra = {"pass_fds": (snap.fd,)} if snap.fd is not None else {}
    r = run(["dpkg-deb", what, snap.path], capture_output=True, timeout=15, **extra)
    if r.returncode != 0 or not isinstance(r.stdout, bytes) or len(r.stdout) > MAX_TAR:
        return None
    out = []
    with tarfile.open(fileobj=io.BytesIO(r.stdout), mode="r:") as t:
        for m in t:
            digest = None
            if m.isfile():
                f = t.extractfile(m)
                digest = hashlib.sha256(f.read() if f else b"").hexdigest()
            out.append((_name(m.name), digest))
    return out


def contents(snap, run=None) -> dict | None:
    """{ctrl: {fichero: sha256}, data: {ruta: sha256}, names: [rutas]} de la copia, o None si no se entiende."""
    run = run or runcmd.run
    try:
        ctrl, data = _tar(snap, "--ctrl-tarfile", run), _tar(snap, "--fsys-tarfile", run)
    except Exception:  # noqa: BLE001 - un paquete que dpkg-deb no abre no se aprueba aquí: decide el camino de siempre
        return None
    if not ctrl or not data:
        return None
    return {"ctrl": {n: d for n, d in ctrl if d}, "data": {n: d for n, d in data if d},
            "names": sorted({n for n, _ in data if n})}


def _load() -> list[dict]:
    p = _file(BOOK)
    try:
        with open(p, encoding="utf-8", newline="\n") as f:
            d = json.load(f)
        items = d["items"]
        if not isinstance(items, list) or not hmac.compare_digest(str(d.get("mac")), _mac(items)):
            return []
        return [i for i in items if obstime.alive_marked(i, ttl_max=TTL_S, now=time.time())]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return []


def _save(items: list[dict]) -> None:
    p = _file(BOOK)
    if p:
        os.makedirs(os.path.dirname(p), exist_ok=True)
        config.write_json(Path(p), {"items": items, "mac": _mac(items)})


def approve(snap, version: str, run=None, pid: int | None = None) -> dict | None:
    """Apunta lo que trae la copia que se acaba de dejar pasar, para el dpkg que preguntó."""
    from arx.modules import selfprotect
    got = contents(snap, run)
    if got is None:
        return None
    asker = up.asking_manager(os.getpid() if pid is None else pid)
    st = selfprotect._stat(asker[1]) if asker else None
    item = {"ver": version, "sha256": snap.sha256, **got, "mgr": [asker[1], st[1]] if st else None,
            "until": time.time() + TTL_S, "plazo": obstime.stamp(TTL_S)}
    _save([i for i in _load() if i.get("sha256") != snap.sha256 or i.get("mgr") != item["mgr"]][-(KEEP - 1):] + [item])
    _write_sums(item)      # ya: una reparación tras un corte no llama al prerm, y su postrm también comprueba
    return item


def _mine(items: list[dict]) -> list[dict]:
    """Las que se apuntaron para el dpkg que pregunta ahora."""
    return [i for i in items if i.get("mgr") and up._in_transaction(os.getpid(), i["mgr"][0], i["mgr"][1])]


def extracted(cidir: str) -> dict | None:
    """{fichero: sha256} de los guiones que dpkg ha sacado (tmp.ci), o None si no hay."""
    out = {}
    try:
        names = os.listdir(cidir)
    except OSError:
        return None
    for n in names:
        try:
            fd = os.open(os.path.join(cidir, n), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            out[n] = ""           # un enlace o algo que no se abre: no es de ningún paquete de Arx
            continue
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(f.fileno())
            ok = stat.S_ISREG(st.st_mode) and st.st_size <= MAX_SCRIPT
            out[n] = hashlib.sha256(f.read()).hexdigest() if ok else ""
    return out or None


def _version_in(cidir: str) -> str | None:
    try:
        with open(os.path.join(cidir, "control"), encoding="utf-8", errors="replace", newline="\n") as f:
            for ln in f.read(MAX_SCRIPT).split("\n"):
                if ln.lower().startswith("version:"):
                    return ln.split(":", 1)[1].strip()
    except OSError:
        pass
    return None


def _write_sums(item: dict) -> None:
    """La lista para el postrm, solo para esta operación: la primera línea dice la versión y qué dpkg (pid y nacimiento),
    y el postrm la usa si las dos son las suyas."""
    if not item.get("mgr"):
        return
    pid, born = item["mgr"]
    p = _file(f"{SUMS}.{pid}")
    if not p:
        return
    body = f"# {item['ver']} {pid} {born}\n" + "".join(f"{d}  {n}\n" for n, d in sorted(item["data"].items()) if "\n" not in n and "\\" not in n)
    config.write_file(p, os.fsencode(body))


def _late_approval(cur: dict, run) -> tuple[bool, str, dict | None]:
    """El gancho no dejó nada apuntado: se mira ahora el paquete que nombra este dpkg, si sus guiones son estos. Sin
    respuesta (ni mensaje ni apunte), lo primero dice si hubo un paquete que no se pudo leer."""
    try:
        found = up.transaction_packages(strict=True)
    except ValueError:
        found = []
    unread = False
    for path, v in found:
        snap = up.snap_of(path)
        got = contents(snap, run) if snap else None
        if got is None:
            unread = True
        elif got["ctrl"] == cur:
            ok, msg = up.check("upgrade", v, background=True, path=path)
            return ok, msg, (approve(snap, v, run) if ok else None)
    return unread, "", None


def control(cidir: str, run=None) -> tuple[bool, str]:
    """El prerm: ¿son los guiones que dpkg acaba de sacar los del paquete que se dejó pasar? (sí, «») o (no, por qué)."""
    cur = extracted(cidir)
    if cur is None:
        return True, ""
    items = _mine(_load())
    for i in reversed(items):
        if i.get("ctrl") == cur:
            _write_sums(i)
            return True, ""
    ver = _version_in(cidir)
    if items:
        detail = tr("the Arx package that dpkg opened is not the one that was checked ({to}): refused",
                    to=str(ver or "?")[:60])
        up._record("upgrade_refused", "crit", detail, what="upgrade", to=ver)
        up._say("🚨 Arx: " + detail + ".", True)
        return False, "arx: " + detail
    ok, msg, item = _late_approval(cur, run)
    if item:
        _write_sums(item)
    if item or msg:
        return ok, msg
    unread = ok
    ok, msg = up.check("upgrade", ver, background=True)
    if unread and not ok:   # no es que no valga: no se ha podido mirar (dpkg-deb no acabó a tiempo, un disco muy cargado…)
        msg = "arx: " + tr("the Arx package ({to}) could not be read to check it, and nothing was changed: run the same "
                           "command again", to=str(ver or "?")[:60])
    return ok, msg


def after(info: str = "/var/lib/dpkg/info", version: str | None = None) -> list[str]:
    """El postinst: lo que se deshizo porque sus ficheros no eran los comprobados, y las rutas instaladas que el paquete
    comprobado no traía. Lo registra, lo avisa y lo devuelve; no decide nada."""
    said = []
    p = _file(MISMATCH)
    try:
        with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
            bad = [ln for ln in f.read(65536).split("\n") if ln]
        os.unlink(p)
    except (OSError, TypeError):
        bad = []
    if bad:
        said.append(tr("the files of an Arx package were not the ones that were checked ({files}): the change was undone",
                       files=", ".join("/" + b[:120] for b in bad[:5])))
    items = [i for i in _load() if version and i.get("ver") == version]
    if items and not bad:
        try:
            with open(os.path.join(info, "arx.list"), encoding="utf-8", errors="replace", newline="\n") as f:
                have = {_name(ln.lstrip("/")) for ln in f.read().split("\n") if ln} - {"", "."}
        except OSError:
            have = set()
        extra = min((sorted(have - set(i["names"])) for i in items), key=len)
        if extra:
            said.append(tr("the Arx package that was installed has files that the checked one did not ({files})",
                           files=", ".join("/" + e[:120] for e in extra[:5])))
        _save([i for i in _load() if i.get("ver") != version])
    for detail in said:
        up._record("upgrade_refused" if bad else "upgrade_unsigned", "crit", detail, what="upgrade", to=version)
        up._say("🚨 Arx: " + detail + ".", True)
    return said
