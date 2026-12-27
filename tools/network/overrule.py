"""Arx · los casos con vetos que aprueba una persona (0.1.3 · B69).

Un veto de una sola red manda el caso a revisión. Quien revisa lo ve en su propia máquina, con los vetos tal como los
firmaron los jurados, y firma con su llave cuáles aparta: esos, por el resumen de sus bytes, y ninguno más. La llave la
delega la maestra por 30 días como mucho, igual que las otras. La firma y la delegación viajan con lo publicado, y el
relevo las comprueba frente a los votos que él recibió.

Lo usan `authority.py` (saca el caso y aplica la firma) y `tools/vaccines/feed.py review` (lo enseña y lo firma).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from datetime import datetime, timedelta, timezone

from arx import consensus

CASE_CTX, SIGNED_CTX = "arx-review-case-v1", "arx-overrule-v1"
KIND = "reviewer-delegation"
MAX_DELEGATION = timedelta(days=30)
_HEX64 = re.compile(r"[0-9a-f]{64}")


def digest(vote) -> str:
    """El resumen de los bytes que firmó el jurado."""
    return hashlib.sha256(base64.b64decode(vote["payload"], validate=True)).hexdigest()


def delegated(outer, master: str, net: str, now: int, revoked=None) -> str | None:
    """La llave de quien revisa si esa delegación de la maestra vale ahora en esa red, o None."""
    d = consensus.unseal(outer, master)
    start = consensus._parse(d.get("not_before")) if d else None
    end = consensus._parse(d.get("not_after")) if d else None
    if not d or d.get("kind") != KIND or d.get("net") != net or not start or not end or end - start > MAX_DELEGATION \
            or not start <= datetime.fromtimestamp(now, timezone.utc) <= end:
        return None
    key = d.get("reviewer_key")
    return key if isinstance(key, str) and _HEX64.fullmatch(key) and key not in (revoked or ()) else None


def open_case(case) -> list[dict]:
    """Los vetos de un caso sacado con `authority.py review`, cada uno abierto con la llave de su jurado. ValueError si
    alguno no es un veto de ese caso firmado por alguien del jurado."""
    if not isinstance(case, dict) or case.get("ctx") != CASE_CTX or not _HEX64.fullmatch(str(case.get("case_id"))) \
            or not isinstance(case.get("panel"), list) or not isinstance(case.get("vetoes"), list) or not case["vetoes"]:
        raise ValueError("not a case for review")
    out = []
    for vote in case["vetoes"]:
        juror = vote.get("node") if isinstance(vote, dict) else None
        body = consensus.unseal(vote, juror) if juror in case["panel"] else None
        if not body or body.get("ctx") != "arx-vote-v1" or body.get("verdict") != "veto" or body.get("juror") != juror \
                or body.get("case_id") != case["case_id"] or body.get("net") != case.get("net"):
            raise ValueError("a vote in the case is not a veto signed by one of its jurors")
        out.append(body)
    if len({b["juror"] for b in out}) != len(out):
        raise ValueError("a juror appears twice")
    return out


def sign(case: dict, secret: bytes, now: int) -> dict:
    """La firma de quien revisa: aparta exactamente los vetos de ese caso."""
    open_case(case)
    return consensus.seal({"ctx": SIGNED_CTX, "net": case["net"], "case_id": case["case_id"],
                           "vetoes": sorted(map(digest, case["vetoes"])), "at": now}, secret)


def problem(signed, reviewer: str, net: str, case_id: str, vetoes: list[dict]) -> str | None:
    """Por qué esa firma no aparta los vetos de ese caso, o None si son exactamente esos."""
    body = consensus.unseal(signed, reviewer)
    if not body or body.get("ctx") != SIGNED_CTX:
        return "not signed with the delegated reviewer key"
    if body.get("net") != net or body.get("case_id") != case_id:
        return "it is for another case"
    try:
        mine = sorted(map(digest, vetoes))
    except (KeyError, TypeError, binascii.Error):
        return "unreadable votes"
    return None if body.get("vetoes") == mine else "its vetoes are not the ones of this case"
