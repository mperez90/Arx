"""Arx · repoindex — qué versiones de Arx publicó su mantenedor, por el índice firmado de su repositorio (N4).

Que Pages conteste 404 a la declaración de una versión no prueba que no la tenga: root controla /etc/hosts y el almacén
de certificados, y puede «contestar» lo que quiera. Lo que sí prueba algo es lo firmado: el InRelease del repositorio
APT de Arx (el mismo que sirve a dnf, Pages lo publica para todos) lleva el campo `Arx-Releases` con las versiones que
tienen declaración del mantenedor, firmado con la llave del repositorio. Esa llave la lleva Arx dentro (ARCHIVE_KEY: la
de packaging/arx-archive-keyring.asc, comprobado por las pruebas); el llavero del paquete solo aporta subclaves nuevas
de esa misma primaria. Una versión que no está en el índice verificado no está publicada; si el índice no se puede
verificar (sin red, caducado, más viejo que uno ya visto, o sin ese campo), no se sabe: nunca «sin declaración».
"""
from __future__ import annotations

import email.utils
import re
import time

from arx import config, openpgp
from arx.statelock import serialized

BASE_URL = "https://mperez90.github.io/Arx/"
INRELEASE_URL = BASE_URL + "apt/dists/stable/InRelease"
FIELD = "arx-releases"
PKG_KEYRING = "/usr/lib/arx/keys/arx-archive-keyring.gpg"
STATE = "repoindex.json"
MAX_INRELEASE = 1 << 20
TTL_S = 6 * 3600
FETCH_TIMEOUT_S = 8
ARCHIVE_KEY = """-----BEGIN PGP PUBLIC KEY BLOCK-----

mQINBGsYIDoBEACe22CJGXFklRC7CNCVn0GjqC2aYUIHaW/noMJtGKX9hLOMgGDM
P9wLCEY/ee5p+wdAIqSmkKF+jcpFFGIbq0yl05BLz/7B1TOgwUUdjz2OeG2zceBX
Mk+WaOt1U0Y9N1BHyp3BVlPtTHhWgiHx3/BKS0Sd+sVt+nsqJmN71cr39WjGDAQn
DFEK63dlKMpOcRcyXmNqznJgcMsdQlF3+JUaRIV99mqpvos/cSrt6BpUWTZpj2pg
tTzyE5JtQVgAsaSaFKndJSZV99fCPoda097Wd9mKmWLrDLtpTjSdyxItB0PWjpIX
1fd6ytbp9XHULyPNnKWUM+WxMV5uOAjaA0nZAAru3M4ivL7FIkEmUzb7x46rMWfM
8MiwI3WEttlriff7j64oG0uRZPnZjtqdIVr9FXJ7yd5MBbQ31/Ux+ALitt1FK9ab
oMEOoopfeAKoNBWcavtsYYaVW54JPUoxdX08nT2l5PFS5yFNGG4Vnw68ah3dKrRD
qv0Bl2hcWMmGb/t65WbnJLX9sz7NHvpCa44L0U0JXb9fuPZjSJTmY2bh64GjYOb6
kfWKHBICODBw7S/5UUzaV45z9JZ5kF4R9gqjOJrhf+rAsrMF0pJNd4mcq2xMHAH1
OTSdBGTn+QvhRamU7ZhSne2I9Vg8Lpfo2Djik7IyCaTY6RKH7tlCs8OJGwARAQAB
tDFBcnggcmVsZWFzZSBzaWduaW5nIGtleSAoZ2l0aHViLmNvbS9tcGVyZXo5MC9B
cngpiQJzBBMBCABdFiEEvjIT4tXJr4FsMCg82UQ2JvRJkWoFAmsYIDobFIAAAAAA
BAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkFo5qABQsJCAcCAiICBhUKCQgLAgQW
AgMBAh4HAheAAAoJENlENib0SZFqk48P/25hiF+Z10H0mQZcKffTP3GCbPsp7Cma
Jr3vn1Nfgen7iUpl4s4oYe2CmlpMS0rk5ViP8G7YG6fSx+zrEnYTxUsnnruvQYwy
icNHRB336WnOzpVKgYNDjJW5StcdDoYAwIfXh4Gy0MGICi/gVdB63mL2hihq4h13
oAMScLdER9V/QX2fw9xzOpXfaR/ZLizZijy9RwnXN8B2aiq3BLucvb4H9dbOAOf3
P2EFlloZ8zjWvnaVk5HPAoCjeH5fLFBpLIjvph+yQ86+QBtqON13zHkVBDC41NQt
eKgQwbIBSs6nPyM+ZKOxXmf86xJIfsonhtGJQ/ke4SFgdsnNUI//Wy/C4K0jpllx
t3yd/zitY60i3S6Q2KuslCCwjluKXSQmucIRMflLQG5FOIlwBF8pohvvZL7MbQzI
KSk2H/BdWZ9l8t8wzzHZPXzAYMw5slRRoBec6Jr7aJPhfPu8Zk+v0JM8R+PnVSWi
k4Hnnm92R7LfckN3oN5YoNAp/0+mmtiy02A1fHYMyWeXQRMU09f0hfwnPP0c7HLD
PRFKnwS2gMsnIP0AVuczSpI6gsSG3oAUUZ4l/dz87PdEGE+0y65MfFuMLpslq5LA
yDoLqyHxm2pbruNVIwUTuf5XwSCcB+Ghx4Z+BG57QY1qSyuT28UtHOk06Ot1oDbm
QPlwvNRPIYjB
=Wvny
-----END PGP PUBLIC KEY BLOCK-----
"""
_mem: dict = {"at": -1e9, "releases": None}


def certs() -> list:
    """La llave del repositorio que Arx lleva dentro, con lo que traiga de ella el llavero del paquete (subclaves nuevas
    de la misma primaria); nada de otra primaria."""
    own = openpgp.dearmor(ARCHIVE_KEY)
    blobs = [own]
    try:
        with open(PKG_KEYRING, "rb") as f:
            blobs.append(f.read(openpgp.MAX_KEYRING + 1))
    except OSError:
        pass
    try:
        return openpgp.merge_certs(blobs, want=set(openpgp.keyring_fprs(own)), trusted=0)
    except Exception:  # noqa: BLE001 - lo del disco no sirve: solo la de dentro
        return openpgp.read_keyring(own)


def _when(value: str | None) -> float | None:
    try:
        return email.utils.parsedate_to_datetime(str(value)).timestamp()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _trusted_now() -> float:
    try:
        from arx.modules import trusttime
        return trusttime.now()
    except Exception:  # noqa: BLE001
        return time.time()


def parse(raw: bytes, now: float | None = None) -> tuple[set[str] | None, float | None]:
    """(versiones publicadas, fecha del índice) de un InRelease firmado con la llave del repositorio de Arx, vigente
    (Valid-Until) y con el campo Arx-Releases; (None, None) si no."""
    from arx.modules import aptchain
    now = _trusted_now() if now is None else now
    got = openpgp.verify_cleartext(raw[:MAX_INRELEASE], certs(), alive_at=now)
    if not got:
        return None, None
    fields, _sums = aptchain.parse_release(got[0])
    until, date = _when(fields.get("valid-until")), _when(fields.get("date"))
    if fields.get("origin") != "Arx" or until is None or date is None or until < now or FIELD not in fields:
        return None, None
    return {v for v in fields[FIELD].split() if v}, date


@serialized("repoindex")
def releases(fetch: bool = True, raw: bytes | None = None, now: float | None = None) -> set[str] | None:
    """Las versiones que el índice firmado dice publicadas, o None si no se puede saber. Un índice más viejo que el
    último que se vio no vale (una copia vieja servida a propósito, dentro de su Valid-Until)."""
    mono = time.monotonic()
    if raw is None and _mem["releases"] is not None and mono - _mem["at"] < TTL_S:
        return set(_mem["releases"])
    if raw is None:
        if not fetch:
            return None
        raw = _fetch()
        if raw is None:
            return None
    rel, date = parse(raw, now)
    if rel is None:
        return None
    st = config.read_json(config.state_dir() / STATE, {}) or {}
    seen = float(st.get("date") or 0)
    if date < seen:
        return None
    if date > seen:
        try:
            config.write_json(config.state_dir() / STATE, {"date": date})
        except OSError:
            pass
    _mem.update(at=mono, releases=frozenset(rel))
    return set(rel)


def _fetch() -> bytes | None:
    import urllib.request
    try:
        req = urllib.request.Request(INRELEASE_URL, headers={"User-Agent": "arx"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as r:   # https fijo; lo que vale es la firma
            data = r.read(MAX_INRELEASE + 1)
    except Exception:  # noqa: BLE001 - sin red: no se sabe
        return None
    return data if len(data) <= MAX_INRELEASE else None


_VERSION_RE = re.compile(r"^(\d+(?:\.\d+)*)(?:[~.-]?(a|b|rc)(\d*))?$")


def version_key(version: str) -> tuple | None:
    """Para ordenar versiones de Arx: 0.1.2rc3 < 0.1.2 < 0.1.2.1 < 0.1.3a1. None si no tiene esa forma."""
    m = _VERSION_RE.match(str(version or "").replace("~", ""))
    if not m:
        return None
    nums = tuple(int(x) for x in m.group(1).split("."))
    nums += (0,) * (8 - len(nums))
    pre = ({"a": 0, "b": 1, "rc": 2}[m.group(2)], int(m.group(3) or 0)) if m.group(2) else (9, 0)
    return nums[:8] + pre


def published(version: str, fetch: bool = True) -> bool | None:
    """¿Publicó el mantenedor esa versión (con su declaración)? True / False por el índice firmado; None si no se
    puede saber. La versión de un .deb de una candidata lleva «~» (0.1.2~rc3) donde su etiqueta no (0.1.2rc3). R4: un
    índice no habla de lo que vino después de él: una versión más nueva que todas las que lista (Pages aún con el índice
    de antes, o uno viejo aún vigente) es «no se sabe», nunca «no publicada»."""
    rel = releases(fetch)
    if rel is None:
        return None
    v = str(version or "")
    if v in rel or v.replace("~", "") in rel:
        return True
    mine, keys = version_key(v), [k for k in (version_key(r) for r in rel) if k is not None]
    if mine is None or not keys or mine > max(keys):
        return None
    return False


# ── R2 (tercera revisión): lo publicado en GitHub, sin llave del mantenedor ───────────────────────────────────────
# Mientras el mantenedor no firme declaraciones (packaging/maintainers.allowed vacío), una versión estable instalada
# desde su publicación (ARX_FROM=release) no tiene declaración: quedaba «no se sabe» y, a las 48 h, pkg_unverified alto
# (H12). Toda versión estable publica SHA256SUMS y su firma SHA256SUMS.asc con la llave del repositorio (05-A1): la
# misma que Arx lleva dentro. Si esa firma verifica, sus sumas declaran lo publicado: el paquete instalado que cuadra con
# ellas está «declarado».
RELEASE_URL = "https://github.com/mperez90/Arx/releases/download/v{tag}/"
SUMS_MAX = 64 * 1024
_SUM_RE = re.compile(r"^([0-9a-f]{64})\s+\*?([A-Za-z0-9._+-]{1,80})$")


def _sums_dir():
    return config.state_dir() / "release-sums"


def parse_sums(text: str) -> dict[str, str]:
    from arx.textio import textlines
    out = {}
    for line in textlines(text):
        m = _SUM_RE.match(line.strip())
        if m:
            out[m.group(2)] = m.group(1)
    return out


def sums_ok(data: bytes, sig: bytes, now: float | None = None) -> bool:
    """¿Firmó SHA256SUMS la llave del repositorio que Arx lleva dentro?"""
    try:
        return openpgp.verify_detached(sig, data, certs(), alive_at=_trusted_now() if now is None else now) is not None
    except Exception:  # noqa: BLE001
        return False


def release_sums(version: str, fetch: bool = True, get=None) -> dict[str, str] | None:
    """{fichero: sha256} de la publicación de esa versión en GitHub, con SHA256SUMS.asc verificado; None si no la hay
    (una candidata no lleva firma), no se pudo bajar o no verifica. A la caché va solo lo que verifica."""
    tag = str(version or "").replace("~", "")
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+-]{0,40}", tag):
        return None
    d = _sums_dir()
    p, ps = d / f"{tag}.SHA256SUMS", d / f"{tag}.SHA256SUMS.asc"
    try:
        with open(p, "rb") as f, open(ps, "rb") as g:
            cached = f.read(SUMS_MAX + 1), g.read(SUMS_MAX + 1)
    except OSError:
        cached = None
    if cached is not None and sums_ok(*cached):
        return parse_sums(cached[0].decode("utf-8", "replace"))
    if not fetch:
        return None
    get = get or _get
    data, sig = get(RELEASE_URL.format(tag=tag) + "SHA256SUMS"), get(RELEASE_URL.format(tag=tag) + "SHA256SUMS.asc")
    if data is None or sig is None or not sums_ok(data, sig):
        return None
    try:
        import os
        os.makedirs(d, mode=0o700, exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
        with open(ps, "wb") as f:
            f.write(sig)
    except OSError:
        pass
    return parse_sums(data.decode("utf-8", "replace"))


def _get(url: str, limit: int = SUMS_MAX) -> bytes | None:
    import urllib.request
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "arx"})
        with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as r:   # https fijo; lo que vale es la firma
            data = r.read(limit + 1)
    except Exception:  # noqa: BLE001 - sin red, o sin ese fichero: no se sabe
        return None
    return data if len(data) <= limit else None
