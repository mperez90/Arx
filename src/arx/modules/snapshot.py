"""Arx · snapshot: lo instalado antes de Arx (o que ya no está en el índice) contra el índice firmado de ENTONCES.

Revisión de L3 (punto 7 a). Lo que Arx encuentra instalado en su primera pasada se sella «al primer uso» (TOFU) y se
verifica después contra los índices firmados de hoy; pero una versión que ya no está en ellos (salió una más nueva y el
servidor no ha actualizado, o se instaló hace años) no tenía con qué probarse. Los archivos históricos de las
distribuciones guardan los índices FIRMADOS de cada momento:

  · Debian: snapshot.debian.org. Su API (/mr/binary/<paquete>/<versión>/binfiles?fileinfo=1) dice en qué archivo
    (debian, debian-security) y desde cuándo (first_seen) está ese .deb; el InRelease de ese momento se comprueba con
    las llaves FIJADAS, su Packages con el sha256 del InRelease, y el .deb con el sha256 de Packages. Lo que diga la API
    no se cree: solo sirve para saber dónde mirar;
  · Ubuntu: Launchpad (getPublishedBinaries) dice cuándo y en qué bolsillo se publicó; snapshot.ubuntu.com da el
    InRelease firmado de ese momento y el resto es igual. (Hoy snapshot.ubuntu.com sirve el archivo «ubuntu»; si no
    sirve «ubuntu-ports», esas versiones siguen como estaban: selladas al primer uso, y se dice.)

Con un presupuesto de descarga (el de pkgseal) y lo más sensible primero. Nada de esto decide en caliente: lo usa la
pasada de pkgseal en su hilo.
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from arx.modules import treeops

SNAP_DEBIAN = "https://snapshot.debian.org"
SNAP_UBUNTU = "https://snapshot.ubuntu.com"
LAUNCHPAD = "https://api.launchpad.net/1.0/ubuntu/+archive/primary"
LAUNCHPAD_DEVEL = "https://api.launchpad.net/devel/ubuntu/+archive/primary"
TIMEOUT_S = 30
MAX_META = 2 * 1024 * 1024        # respuestas JSON de las API
MAX_INRELEASE = 4 * 1024 * 1024
MAX_INDEX = 64 * 1024 * 1024      # un Packages.xz de main (Debian, arm64) mide ~10 MiB
_TS = re.compile(r"^[0-9]{8}T[0-9]{6}Z$")
_SAFE = re.compile(r"^[A-Za-z0-9.+~:_-]+$")
UBUNTU_MAIN_ARCHES = ("amd64", "i386")


def os_release(path: str = "/etc/os-release") -> dict:
    out = {}
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                k, sep, v = line.strip().partition("=")
                if sep:
                    out[k] = v.strip().strip('"')
    except OSError:
        pass
    return out


_last_get = [0.0]
MIN_GAP_S = 1.0          # revisión de L3 (R9): una petición por segundo como mucho (servicios públicos y gratuitos)


def _get(url: str, limit: int, budget: list | None = None) -> bytes | None:
    """GET por https (nada más), con tope de tamaño, a un ritmo moderado y descontando del presupuesto. None si falla."""
    if not url.startswith("https://"):
        return None
    import time as _time
    wait = _last_get[0] + MIN_GAP_S - _time.monotonic()
    if wait > 0:
        _time.sleep(min(wait, MIN_GAP_S))
    _last_get[0] = _time.monotonic()
    from arx import tlspin
    if urllib.parse.urlsplit(url).hostname in tlspin.HOSTS["launchpad"]:
        # tercera revisión de L3 (T5): la API de Launchpad es el ancla del nivel «launchpad»: con las raíces de Arx y su
        # huella fijada, nunca con el almacén de CA del sistema
        data = tlspin.get(url, limit, "launchpad")
        if data is None:
            return None
    else:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Arx"})
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:   # noqa: S310 (https fijo)
                data = r.read(limit + 1)
        except (OSError, ValueError):
            return None
    if len(data) > limit:
        return None
    if budget is not None:
        if budget[0] < len(data):
            return None
        budget[0] -= len(data)
    return data


def _json(url: str, budget: list | None) -> dict | None:
    raw = _get(url, MAX_META, budget)
    try:
        d = json.loads(raw or b"")
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


# ── dónde mirar ────────────────────────────────────────────────────────────────
def debian_candidates(pkg: str, version: str, arch: str, codename: str, budget: list | None) -> list[dict]:
    """[(archivo, momento, suite, componente)] donde snapshot.debian.org vio ese .deb."""
    if not (_SAFE.match(pkg) and _SAFE.match(version) and _SAFE.match(arch) and _SAFE.match(codename or "")):
        return []
    url = (f"{SNAP_DEBIAN}/mr/binary/{urllib.parse.quote(pkg, safe='')}/{urllib.parse.quote(version, safe='')}"
           "/binfiles?fileinfo=1")
    d = _json(url, budget)
    out = []
    for item in (d or {}).get("result") or []:
        if not isinstance(item, dict) or item.get("architecture") not in (arch, "all"):
            continue
        for info in ((d or {}).get("fileinfo") or {}).get(item.get("hash")) or []:
            archive, ts, path = info.get("archive_name"), info.get("first_seen"), info.get("path") or ""
            if archive not in ("debian", "debian-security") or not _TS.match(str(ts or "")):
                continue
            parts = [p for p in path.split("/") if p]
            comp = parts[2] if parts[:2] == ["pool", "updates"] and len(parts) > 2 else (parts[1] if len(parts) > 1
                                                                                          else "main")
            suites = ([f"{codename}-security", f"{codename}/updates"] if archive == "debian-security" else
                      [f"{codename}-updates", codename, f"{codename}-proposed-updates", f"{codename}-backports"])
            for suite in suites:
                out.append({"base": f"{SNAP_DEBIAN}/archive/{archive}/{ts}", "suite": suite, "comp": comp,
                            "arch": item.get("architecture")})
    return out[:16]


def ubuntu_candidates(pkg: str, version: str, arch: str, budget: list | None) -> list[dict]:
    """Por Launchpad: cuándo y dónde se publicó esa versión; el índice firmado de entonces, de snapshot.ubuntu.com."""
    if not (_SAFE.match(pkg) and _SAFE.match(version) and _SAFE.match(arch)):
        return []
    q = urllib.parse.urlencode({"ws.op": "getPublishedBinaries", "binary_name": pkg, "version": version,
                                "exact_match": "true"})
    d = _json(f"{LAUNCHPAD}?{q}", budget)
    out, seen = [], set()
    archive = "ubuntu" if arch in UBUNTU_MAIN_ARCHES or arch == "all" else "ubuntu-ports"
    for e in (d or {}).get("entries") or []:
        if not isinstance(e, dict) or e.get("binary_package_version") != version:
            continue
        das = str(e.get("distro_arch_series_link") or "").rstrip("/").split("/")
        if len(das) < 2 or (e.get("architecture_specific") and das[-1] != arch):
            continue
        series, pocket = das[-2], str(e.get("pocket") or "Release")
        try:
            when = datetime.fromisoformat(str(e.get("date_published")).replace("Z", "+00:00")) + timedelta(hours=2)
        except ValueError:
            continue
        ts = when.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        suite = series if pocket == "Release" else f"{series}-{pocket.lower()}"
        key = (suite, ts)
        if key in seen or not _SAFE.match(series):
            continue
        seen.add(key)
        out.append({"base": f"{SNAP_UBUNTU}/{archive}/{ts}", "suite": suite,
                    "comp": str(e.get("component_name") or "main"), "arch": arch})
    return out[:8]


# ── probarlo ─────────────────────────────────────────────────────────────────
_index_cache: dict = {}


def _signed_record(cand: dict, certs: list, pkg: str, version: str, arch: str, budget: list | None) -> dict | None:
    """El registro firmado de ese paquete en el índice de ese momento: {sha256, size, filename, base} o None."""
    from arx import openpgp
    from arx.modules import aptchain
    ckey = (cand["base"], cand["suite"], cand["comp"], arch)
    got_c = _index_cache[ckey] if ckey in _index_cache else _cache_get(ckey, certs, cand["comp"], arch)
    if got_c:
        _index_cache[ckey] = got_c
    elif ckey not in _index_cache:
        raw = _get(f"{cand['base']}/dists/{cand['suite']}/InRelease", MAX_INRELEASE, budget)
        got = openpgp.verify_cleartext(raw, certs) if raw else None   # histórico: la llave viva al firmar
        if got:
            _fields, sums = aptchain.parse_release(got[0])
            for ext in (".xz", ".gz", ""):
                rel = f"{cand['comp']}/binary-{arch}/Packages{ext}"
                if rel not in sums:
                    continue
                data = _get(f"{cand['base']}/dists/{cand['suite']}/{rel}", MAX_INDEX, budget)
                import hashlib
                if data is None or (hashlib.sha256(data).hexdigest(), len(data)) != tuple(sums[rel]):
                    continue
                path = _cache_put(ckey, ext, data, raw)
                got_c = (path, tuple(sums[rel])) if path else None
                break
        _index_cache[ckey] = got_c
    if not got_c:
        return None
    path, want = got_c
    if _file_sum(path) != want:    # T4: también entre una lectura y la siguiente de la misma pasada
        _index_cache[ckey] = None
        return None
    recs = aptchain.deb_records(path, {(pkg, arch, version)})
    rec = recs.get((pkg, arch, version))
    return {**rec, "base": cand["base"]} if rec else None


def verify(pkg: str, version: str, arch: str, certs: list, budget: list | None, dest_dir: str,
           osr: dict | None = None) -> tuple[str, str] | None:
    """(ruta del .deb bajado y comprobado contra el índice firmado de su momento, su sha256), o None. Quien llama lo
    compara con lo instalado y lo borra."""
    from arx.modules import aptchain
    osr = os_release() if osr is None else osr
    distro, codename = osr.get("ID"), osr.get("VERSION_CODENAME")
    if not certs or not codename:
        return None
    if distro == "debian":
        cands = debian_candidates(pkg, version, arch, codename, budget)
    elif distro == "ubuntu":
        cands = ubuntu_candidates(pkg, version, arch, budget)
    else:
        return None
    for cand in cands:
        rec = _signed_record(cand, certs, pkg, version, cand.get("arch") or arch, budget)
        if not rec:
            continue
        dest = os.path.join(dest_dir, f"{rec['sha256']}.deb")
        left = budget if budget is not None else [aptchain.MAX_DEB]
        got = aptchain.download([rec["base"]], rec["filename"], rec["sha256"], rec["size"], dest, left)
        if got:
            return got, rec["sha256"]
    return None


# ── lo que Arx vio firmado y ya no está en el espejo ─────────────────────────────────────────────────────────────
def file_urls(pkg: str, version: str, arch: str, budget: list | None, osr: dict | None = None) -> list[str]:
    """Dónde sigue estando el .deb de una versión que el espejo ya borró: snapshot.debian.org (por su sha1) o la
    biblioteca de Launchpad. Lo que se baje de ahí solo vale si su sha256 es el que Arx VIO en un índice firmado
    (pkgseal lo guarda al verlo): estas URL no se creen, solo dicen dónde buscar."""
    if not (_SAFE.match(pkg) and _SAFE.match(version) and _SAFE.match(arch)):
        return []
    osr = os_release() if osr is None else osr
    out = []
    if osr.get("ID") == "debian":
        url = (f"{SNAP_DEBIAN}/mr/binary/{urllib.parse.quote(pkg, safe='')}/{urllib.parse.quote(version, safe='')}"
               "/binfiles")
        for item in (_json(url, budget) or {}).get("result") or []:
            if isinstance(item, dict) and item.get("architecture") in (arch, "all") \
                    and re.fullmatch(r"[0-9a-f]{40}", str(item.get("hash") or "")):
                out.append(f"{SNAP_DEBIAN}/file/{item['hash']}")
    elif osr.get("ID") == "ubuntu":
        q = urllib.parse.urlencode({"ws.op": "getPublishedBinaries", "binary_name": pkg, "version": version,
                                    "exact_match": "true"})
        for e in ((_json(f"{LAUNCHPAD_DEVEL}?{q}", budget) or {}).get("entries") or [])[:20]:
            das = str((e or {}).get("distro_arch_series_link") or "").rstrip("/").split("/")
            if not isinstance(e, dict) or (e.get("architecture_specific") and das[-1:] != [arch]):
                continue
            link = str(e.get("self_link") or "")
            if not link.startswith(LAUNCHPAD_DEVEL + "/+binarypub/"):
                continue
            raw = _get(link + "?ws.op=binaryFileUrls", MAX_META, budget)
            try:
                urls = json.loads(raw or b"[]")
            except ValueError:
                urls = []
            out += [u for u in urls if isinstance(u, str) and u.startswith("https://launchpad.net/")
                    and u.endswith(".deb")]
            if out:
                break
    return out[:4]


def fetch_seen(pkg: str, version: str, arch: str, seen: dict, budget: list | None, dest_dir: str,
               osr: dict | None = None) -> str | None:
    """El .deb cuyo sha256 Arx vio firmado (`seen`: {sha256, size}), de donde siga estando. None si no."""
    from arx.modules import aptchain
    sha, size = str(seen.get("sha256") or ""), int(seen.get("size") or 0)
    if not re.fullmatch(r"[0-9a-f]{64}", sha) or size <= 0:
        return None
    dest = os.path.join(dest_dir, f"{sha}.deb")
    left = budget if budget is not None else [aptchain.MAX_DEB]
    for url in file_urls(pkg, version, arch, budget, osr):
        base, _, name = url.rpartition("/")
        got = aptchain.download([base], name, sha, size, dest, left)
        if got:
            return got
    return None


# ── Ubuntu: Launchpad sobre TLS como ancla de Canonical (lo que snapshot.ubuntu.com no sirve) ─────────────────────
# Para una versión de Ubuntu (sobre todo de ubuntu-ports, que snapshot.ubuntu.com no sirve) que ya no está en ningún
# índice y que Arx no llegó a ver firmada: la API de Launchpad, por https a launchpad.net, publica cada binario con su
# sha256 y su tamaño (binaryFileUrls con include_meta). No es una firma OpenPGP de Canonical: es Canonical diciéndolo
# por TLS. Por eso queda en otro nivel («launchpad», no «signed»), y lo dice arx doctor. Tercera revisión (T5): ese TLS
# es el de Arx (tlspin: sus raíces y su huella SPKI fijada, no el almacén del sistema), y un
# manifiesto que cambió tras sellarse no se blanquea por casar con Launchpad (pkgseal).
def launchpad_record(pkg: str, version: str, arch: str, series: str, budget: list | None) -> dict | None:
    """{sha256, size, url} del .deb de esa versión publicada en el archivo primario de Ubuntu para ESA serie, según
    Launchpad (TLS), o None."""
    if not (_SAFE.match(pkg) and _SAFE.match(version) and _SAFE.match(arch) and _SAFE.match(series or "")):
        return None
    q = urllib.parse.urlencode({"ws.op": "getPublishedBinaries", "binary_name": pkg, "version": version,
                                "exact_match": "true"})
    want = f"{pkg}_{version.split(':', 1)[-1]}_"
    for e in ((_json(f"{LAUNCHPAD_DEVEL}?{q}", budget) or {}).get("entries") or [])[:40]:
        if not isinstance(e, dict) or e.get("binary_package_name") != pkg or e.get("binary_package_version") != version:
            continue
        das = str(e.get("distro_arch_series_link") or "").rstrip("/").split("/")
        if len(das) < 2 or das[-2] != series or (e.get("architecture_specific") and das[-1] != arch):
            continue
        if not e.get("date_published"):
            continue   # nunca llegó a publicarse
        link = str(e.get("self_link") or "")
        if not link.startswith(LAUNCHPAD_DEVEL + "/+binarypub/"):
            continue
        raw = _get(link + "?ws.op=binaryFileUrls&include_meta=true", MAX_META, budget)
        try:
            files = json.loads(raw or b"[]")
        except ValueError:
            continue
        for f in files if isinstance(files, list) else []:
            url = str((f or {}).get("url") or "")
            name = url.rsplit("/", 1)[-1]
            if url.startswith("https://launchpad.net/") and name.startswith(want) and name.endswith(".deb") \
                    and re.fullmatch(r"[0-9a-f]{64}", str(f.get("sha256") or "")) and int(f.get("size") or 0) > 0:
                return {"sha256": f["sha256"], "size": int(f["size"]), "url": url}
    return None


def verify_launchpad(pkg: str, version: str, arch: str, budget: list | None, dest_dir: str,
                     osr: dict | None = None) -> tuple[str, str] | None:
    """(ruta del .deb bajado de Launchpad con el sha256 que publica Launchpad, ese sha256) o None. Solo Ubuntu."""
    from arx.modules import aptchain
    osr = os_release() if osr is None else osr
    if osr.get("ID") != "ubuntu" or not osr.get("VERSION_CODENAME"):
        return None
    rec = launchpad_record(pkg, version, arch, osr["VERSION_CODENAME"], budget)
    if not rec:
        return None
    base, _, name = rec["url"].rpartition("/")
    dest = os.path.join(dest_dir, f"{rec['sha256']}.deb")
    left = budget if budget is not None else [aptchain.MAX_DEB]
    got = aptchain.download([base], name, rec["sha256"], rec["size"], dest, left)
    return (got, rec["sha256"]) if got else None


CACHE_MAX_BYTES = 256 * 1024 * 1024    # R9: los índices de cada momento (no cambian: snapshot es inmutable)


def _cache_dir():
    from arx import config
    return config.state_dir() / "snapshot-cache"


def _cache_name(ckey: tuple) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(list(ckey)).encode()).hexdigest()[:32]


def _file_sum(path) -> tuple[str, int] | None:
    import hashlib
    h, n = hashlib.sha256(), 0
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
                n += len(chunk)
    except OSError:
        return None
    return h.hexdigest(), n


def _cache_get(ckey: tuple, certs: list, comp: str, arch: str) -> tuple[str, tuple] | None:
    """Tercera revisión de L3 (T4): un índice de la caché vale solo si su sha256 y su tamaño son los FIRMADOS. Con él
    se guarda el InRelease de su momento, y al leer se vuelve a verificar con las llaves y se comprueba el índice contra
    sus sumas: un índice cambiado en disco (para que un .deb con puerta trasera «salga» en él), uno a medio escribir o
    uno de otra fecha no se usa; se borra y se vuelve a bajar."""
    from arx import openpgp
    from arx.modules import aptchain
    d = _cache_dir()
    name = _cache_name(ckey)
    try:
        raw = (d / f"{name}_InRelease").read_bytes()
    except OSError:
        raw = None
    sums = None
    if raw:
        got = openpgp.verify_cleartext(raw, certs) if certs else None
        sums = aptchain.parse_release(got[0])[1] if got else None
    for ext in (".xz", ".gz", ""):
        p = d / f"{name}_Packages{ext}"
        if not p.exists():
            continue
        want = (sums or {}).get(f"{comp}/binary-{arch}/Packages{ext}")
        if want and _file_sum(p) == tuple(want):
            return str(p), tuple(want)
        for gone in (p, d / f"{name}_InRelease"):
            try:
                treeops.remove(gone, missing_ok=False)
            except OSError:
                pass
    return None


def _write_private(p, data: bytes) -> None:
    tmp = treeops.temp_for(p, f".{p.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, p)


def _cache_put(ckey: tuple, ext: str, data: bytes, inrelease: bytes) -> str | None:
    """Revisión de L3 (R9): en el estado de Arx (nunca en /tmp) y para siempre (lo de una fecha no cambia), con tope.
    T4: con el InRelease firmado que da su sha256 y su tamaño (se comprueban al leer)."""
    d = _cache_dir()
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
        p = d / f"{_cache_name(ckey)}_Packages{ext}"
        _write_private(d / f"{_cache_name(ckey)}_InRelease", inrelease)
        _write_private(p, data)
        files = sorted(((e.stat().st_mtime, e.stat().st_size, e.path) for e in os.scandir(d) if e.is_file()))
        total = sum(x[1] for x in files)
        for _m, size, path in files:
            if total <= CACHE_MAX_BYTES or path in (str(p), str(d / f"{_cache_name(ckey)}_InRelease")):
                continue
            treeops.remove(path, missing_ok=False)
            total -= size
        return str(p)
    except OSError:
        return None


def clear() -> None:
    """Fin de una pasada (la caché en disco se queda: lo de una fecha no cambia)."""
    _index_cache.clear()
