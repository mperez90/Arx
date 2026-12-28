"""0.1.3 (A33): ¿es el TPM de este servidor el chip que dice su certificado de fábrica?

Se pregunta una vez por arranque, desde un hilo del guardián (crear la llave de fábrica puede tardar segundos en un chip de
verdad), y se guarda lo contestado. `arx doctor` lo dice siempre; un aviso solo sale cuando la llave del certificado no es la
de este TPM. No traer certificado es lo normal en muchas nubes: no se avisa y no cambia nada."""
from __future__ import annotations

import base64
import threading
import time
import urllib.request

from arx import config
from arx.i18n import tr

STATE = "tpm-chip.json"
SETTLE_S = 300.0          # al arrancar, el TPM es de quien descifra el disco y del gate
RETRY_S = 1800.0
ASK_EVERY_S = 86400.0     # una autoridad intermedia que no se pudo bajar no se pide más que una vez al día
FETCH_TIMEOUT_S = 5.0
FETCH_MAX = 64 * 1024
ISSUERS = 16
STATES = ("none", "program", "busy", "bare", "closed", "foreign", "unknown", "vouched")

_look: dict = {"at": None, "tries": 0}
_run_lock = threading.Lock()


def _path():
    return config.state_dir() / STATE


def last() -> dict | None:
    """Lo que contestó en este arranque; None si aún no se ha preguntado."""
    from arx.modules import selfprotect
    d = config.read_json(_path(), None)
    boot = selfprotect._boot_id()
    return d if isinstance(d, dict) and boot and d.get("boot") == boot and d.get("state") in STATES else None


def fetch(url: str) -> bytes:
    """Lo que hay en una dirección de los fabricantes (attest_x509.aia_ok ya la miró): sin redirecciones y con tope."""
    from arx.engine import _NoRedirect
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(urllib.request.Request(url, headers={"User-Agent": "arx"}), timeout=FETCH_TIMEOUT_S) as r:
        raw = r.read(FETCH_MAX + 1)
    if len(raw) > FETCH_MAX:
        raise ValueError("certificate too long")
    return raw


def _issuers(d) -> list[bytes]:
    return _ders((d.get("issuers") if isinstance(d, dict) and isinstance(d.get("issuers"), list) else [])[:ISSUERS])


def _ders(texts: list) -> list[bytes]:
    out = []
    for c in texts:
        try:
            out.append(base64.b64decode(c, validate=True))
        except (ValueError, TypeError):
            continue
    return out


def update(net: bool = False, tpm: bool = True) -> dict:
    """Pregunta al TPM y lo guarda. `net`: con lo que falte para llegar al fabricante, si lo pide una persona. Sin `tpm` no
    lo abre: sigue el certificado que el TPM ya probó en este arranque."""
    from arx import tpmek
    from arx.modules import selfprotect
    had, now = config.read_json(_path(), None), time.time()
    had = had if isinstance(had, dict) else {}
    pool, asked = _issuers(had), had.get("asked")
    ask = net and not (isinstance(asked, (int, float)) and 0 <= now - asked < ASK_EVERY_S)
    if tpm:
        got = tpmek.examine(fetch if ask else None, pool)
    else:
        kept = last() or {}
        certs = _ders([kept.get("cert"), *(kept["chain"] if isinstance(kept.get("chain"), list) else [])])
        if kept.get("state") != "unknown" or not certs:
            return kept or {"state": "busy", "why": "?"}
        got = {"srk": kept.get("srk"), **tpmek.follow(certs[0], certs[1:], fetch if ask else None, pool)}
    if got["state"] == "busy":
        return got
    new = got.pop("new", [])
    if "cert" in got:
        got.update(cert=base64.b64encode(got["cert"]).decode(), chain=[base64.b64encode(c).decode() for c in got["chain"]])
    with config.locked("tpm-chip"):          # el guardián y un `arx doctor` a la vez: ninguno pierde lo que bajó el otro
        pool = _issuers(config.read_json(_path(), None))
        keep = {**got, "boot": selfprotect._boot_id(), "at": int(now),
                "issuers": [base64.b64encode(c).decode() for c in ([c for c in new if c not in pool] + pool)[:ISSUERS]]}
        if ask and got["state"] == "unknown":
            keep["asked"] = int(now)
        config.write_json(_path(), keep, soft=True)
    return keep


def due() -> bool:
    """¿Toca preguntar? Una vez por arranque, pasados unos minutos; si el TPM estaba ocupado, más tarde."""
    now = time.monotonic()
    if _look["at"] is None:
        _look["at"] = now + SETTLE_S
    if now < _look["at"]:
        return False
    _look["at"] = now + RETRY_S
    return last() is None


def update_safely() -> None:
    if not _run_lock.acquire(blocking=False):
        return
    try:
        update()
    except Exception as err:  # noqa: BLE001 - un fallo aquí no tumba al guardián: se cuenta y se vuelve a intentar
        from arx.modules import vitals
        vitals.swallowed("tpmchip.update", err)
    finally:
        _run_lock.release()


def findings() -> list[dict]:
    got = last()
    if got is None or got["state"] != "foreign":
        return []
    return [{"sev": "med", "kind": "self_tamper", "item": "tpm",
             "detail": tr("the TPM does not hold the key of its own factory certificate"),
             "why": tr("either its certificate was copied from another chip or something answers in its place. Arx keeps "
                       "protecting as before. If this is a virtual machine that was cloned or moved, nothing to do; if not, "
                       "look at what changed in the hardware or in the hypervisor"),
             "fp_key": f"self_tamper|tpm_foreign|{str(got.get('srk') or '')[:32]}"}]
