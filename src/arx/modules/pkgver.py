"""Arx · pkgver: comparar versiones como lo hacen dpkg y rpm (C1, 0.1.0)

Un «vulnerable hasta 1.2-3» solo vale si se compara como el gestor de paquetes de ESTE sistema: `1.2~rc1` es anterior a
`1.2` en Debian, `1:1.0` posterior a `2.0`, y en rpm `1.0^git1` posterior a `1.0` pero `1.0~rc1` anterior. Las dos
funciones siguen el algoritmo de sus herramientas (verrevcmp de dpkg, rpmvercmp de rpm), sin llamar a ninguna.
"""
from __future__ import annotations

import re


# ── dpkg ─────────────────────────────────────────────────────────────────────
def _order(c: str) -> int:
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256 if c else 0


def _verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _order(a[i]) if i < len(a) else 0
            bc = _order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _dpkg_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, _, v = v.partition(":")
        try:
            epoch = int(e)
        except ValueError:
            epoch = 0
    upstream, sep, rev = v.rpartition("-")
    if not sep:
        upstream, rev = v, ""
    return epoch, upstream, rev


def dpkg_cmp(a: str, b: str) -> int:
    """<0, 0 o >0 como `dpkg --compare-versions a lt|eq|gt b`."""
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _verrevcmp(ua, ub)
    if c:
        return -1 if c < 0 else 1
    c = _verrevcmp(ra, rb)
    return (c > 0) - (c < 0)


# ── rpm ──────────────────────────────────────────────────────────────────────
_SEG = re.compile(r"(\d+|[A-Za-z]+|~|\^)")


def rpmvercmp(a: str, b: str) -> int:
    """El rpmvercmp de rpm (con ~ antes que nada y ^ después del final)."""
    if a == b:
        return 0
    i = j = 0
    while True:
        while i < len(a) and not (a[i].isalnum() or a[i] in "~^"):
            i += 1
        while j < len(b) and not (b[j].isalnum() or b[j] in "~^"):
            j += 1
        if (i < len(a) and a[i] == "~") or (j < len(b) and b[j] == "~"):
            if i >= len(a) or a[i] != "~":
                return 1
            if j >= len(b) or b[j] != "~":
                return -1
            i += 1
            j += 1
            continue
        if (i < len(a) and a[i] == "^") or (j < len(b) and b[j] == "^"):
            if i >= len(a):
                return -1
            if j >= len(b):
                return 1
            if a[i] != "^":
                return 1
            if b[j] != "^":
                return -1
            i += 1
            j += 1
            continue
        if i >= len(a) or j >= len(b):
            break
        ma, mb = _SEG.match(a, i), _SEG.match(b, j)
        sa, sb = (ma.group(0) if ma else ""), (mb.group(0) if mb else "")
        if not sa or not sb:
            break
        num = sa.isdigit()
        if num != sb.isdigit():
            return 1 if num else -1
        if num:
            na, nb = sa.lstrip("0") or "0", sb.lstrip("0") or "0"
            if len(na) != len(nb):
                return 1 if len(na) > len(nb) else -1
            if na != nb:
                return 1 if na > nb else -1
        elif sa != sb:
            return 1 if sa > sb else -1
        i += len(sa)
        j += len(sb)
    rest_a, rest_b = i < len(a), j < len(b)
    if not rest_a and not rest_b:
        return 0
    return 1 if rest_a else -1


def _rpm_split(v: str) -> tuple[int, str, str]:
    v = v.strip()
    epoch = 0
    if ":" in v:
        e, _, v = v.partition(":")
        try:
            epoch = int(e or 0)
        except ValueError:
            epoch = 0
    ver, sep, rel = v.rpartition("-")
    if not sep:
        ver, rel = v, ""
    return epoch, ver, rel


def rpm_cmp(a: str, b: str) -> int:
    """<0, 0 o >0 entre dos «[epoch:]versión-release» como rpm (sin release en uno de los dos, no cuenta)."""
    ea, va, ra = _rpm_split(a)
    eb, vb, rb = _rpm_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = rpmvercmp(va, vb)
    if c or not ra or not rb:
        return c
    return rpmvercmp(ra, rb)


def compare(kind: str, a: str, b: str) -> int:
    return rpm_cmp(a, b) if kind == "rpm" else dpkg_cmp(a, b)
