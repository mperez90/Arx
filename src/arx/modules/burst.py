"""Arx · ráfagas de cambios de un mismo fichero de integridad: UN incidente (rc4).

Piloto B, escenario «f5-lenta»: se escribe /etc/sudoers.d/zz-f5-lenta letra a letra, una cada 4 s. Cada estado intermedio tiene
su propio contenido, su propia huella (`integrity|ruta|sha`) y, con ella, su incidente, su pendiente Tier 2 y su aviso: ~28 crit en
2 minutos por host («concede algo nuevo: n», «no», «nob»…), que luego M2 agrupa en «5, 7, 11 cambio(s)». No es un falso positivo,
pero por el canal llega una tormenta.

Aquí, los cambios sucesivos del MISMO fichero dentro de una ventana (`WINDOW_S` desde el primero) son un solo incidente:

  · el primer estado sale tal cual: incidente y aviso al instante, sin retrasarlo;
  · los siguientes toman la huella del primero (`fp_key` raíz) y llevan `burst`: el incidente se ACTUALIZA con el último estado,
    un recuento y la lista de cambios, sin aviso nuevo, salvo que suba la severidad (aviso en ese momento);
  · al vencer la ventana se avisa UNA vez con el estado final, si cambió desde lo último que se avisó;
  · el estado final sigue siendo ese mismo incidente mientras el fichero siga así (un fichero desviado que nadie acepta
    se ve en cada barrido): sin esto, cada barrido lo daría por nuevo. Un estado distinto, ya fuera de la ventana, abre otro.

Los estados intermedios no se pierden: cada actualización va al registro de incidentes (el último gana en `arx explain`) y la
lista de cambios viaja en la evidencia. El registro se guarda en disco: un reinicio no convierte el estado final en un hallazgo nuevo.
Solo lo usa el bucle del guardián, un hilo."""
from __future__ import annotations

import time
from typing import Any

from arx import config, redact

WINDOW_S = 60.0     # desde el primer cambio
MAX_STATES = 40     # cambios que viajan en la evidencia (el primero y los últimos); el recuento es exacto
MAX_BURSTS = 256    # ficheros con ráfaga recordada (un fichero desviado que nadie acepta no caduca)
MAX_WHAT = 200      # lo que se guarda de cada cambio
_RANK = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}

_cache: dict[str, Any] = {"path": None, "reg": None}


def _now() -> float:
    return time.time()


def _file() -> str:
    return str(config.state_dir() / "integrity_bursts.json")


def reset() -> None:
    """Olvida lo cargado en memoria (las pruebas, y quien cambie de directorio de estado)."""
    _cache.update(path=None, reg=None)


def _valid(b: Any) -> bool:
    return (isinstance(b, dict) and isinstance(b.get("root"), str) and isinstance(b.get("last"), str)
            and isinstance(b.get("alerted"), str) and isinstance(b.get("t0"), (int, float))
            and isinstance(b.get("states"), list) and isinstance(b.get("n"), int))


def _registry() -> dict[str, dict]:
    path = _file()
    if _cache["path"] != path or _cache["reg"] is None:
        raw = config.read_json(path, {})
        _cache.update(path=path, reg={k: b for k, b in raw.items() if isinstance(k, str) and _valid(b)}
                      if isinstance(raw, dict) else {})
    return _cache["reg"]


def _save() -> None:
    try:
        config.write_json(_file(), _registry(), soft=True)
    except OSError:
        pass  # sin disco la ráfaga sigue funcionando en memoria; solo se pierde al reiniciar


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _key_of(f: dict) -> str | None:
    """La clave de la ráfaga: la ruta (y, aparte, sus permisos: es otro cambio). None si no es un cambio de un fichero."""
    if f.get("kind") != "integrity":
        return None
    path = (f.get("target") or {}).get("path")
    fp_key = f.get("fp_key")
    if not path or not isinstance(fp_key, str) or not fp_key.startswith(f"integrity|{path}|"):
        return None
    tag = fp_key[len(f"integrity|{path}|"):]
    return f"{path}#perm" if tag.startswith("perm:") else path


def _new(f: dict, now: float) -> dict:
    return {"root": f["fp_key"], "t0": now, "last": f["fp_key"], "last_at": now, "alerted": f["fp_key"],
            "sev_alerted": f.get("sev"), "n": 1, "states": [_state(f, now)], "closed": False}


def _state(f: dict, now: float) -> dict:
    return {"at": _iso(now), "sev": f.get("sev"), "what": redact.scrub(str(f.get("detail") or ""))[:MAX_WHAT]}


def _expired(b: dict, now: float) -> bool:
    age = now - b["t0"]
    return age >= WINDOW_S or age < 0  # con el reloj hacia atrás la ventana no se queda abierta para siempre


def _info(b: dict, phase: str) -> dict:
    """Lo que viaja con el hallazgo: recuento, duración, fase y lista de cambios."""
    return {"n": b["n"], "window_s": int(max(0.0, b["last_at"] - b["t0"])), "phase": phase,
            "changes": [dict(s) for s in b["states"]], "omitted": max(0, b["n"] - len(b["states"]))}


def _rises(f: dict, b: dict) -> bool:
    return _RANK.get(f.get("sev"), 9) < _RANK.get(b.get("sev_alerted"), 9)


def _apply(reg: dict, key: str, f: dict, now: float) -> bool:
    """Lo que toca a este hallazgo según la ráfaga de su fichero. True si el registro cambió."""
    state = f["fp_key"]
    b = reg.get(key)
    if b is None or _expired(b, now) and state != b["last"]:  # (una ráfaga cerrada está siempre vencida)
        reg[key] = _new(f, now)          # el primer estado de una ráfaga: sale tal cual (incidente y aviso al instante)
        return True
    f["fp_key"] = b["root"]              # el mismo incidente que el primero
    if state == b["last"]:
        if b["closed"] or not _expired(b, now):
            return False                  # el mismo estado, otra vez: nada que registrar
        b["closed"] = True                # la ventana venció sin más cambios: el estado final
        if b["last"] != b["alerted"]:
            b["alerted"], b["sev_alerted"] = b["last"], f.get("sev")
            f["burst"] = _info(b, "closing")
        return True
    # un estado nuevo DENTRO de la ventana
    b["n"] += 1
    b["last"], b["last_at"] = state, now
    b["states"].append(_state(f, now))
    if len(b["states"]) > MAX_STATES:
        del b["states"][1]                # se conserva el primero y los últimos
    phase = "update"
    if _rises(f, b):
        phase, b["alerted"], b["sev_alerted"] = "escalated", state, f.get("sev")
    f["burst"] = _info(b, phase)
    return True


def forget(path: str) -> None:
    """La ráfaga de un cambio que se explicó y no llegó a ser un incidente: el siguiente empieza de cero."""
    if _registry().pop(path, None) is not None:
        _save()


def coalesce(findings: list[dict], now: float | None = None) -> list[dict]:
    """Aplica las ráfagas a los hallazgos de integridad de UN barrido completo (los que `integrity.drift` devolvió). Reescribe
    la huella de los estados intermedios y les pone `burst`. Un fichero que ya no está desviado (volvió a como estaba, o se
    aceptó) no avisa: su ráfaga se cierra al vencer la ventana, y un estado transitorio «limpio» en mitad de una escritura no la
    parte en dos. Las cerradas se recuerdan: el mismo estado que vuelve es el mismo incidente, como con la huella por contenido."""
    now = _now() if now is None else now
    reg = _registry()
    changed, seen = False, set()
    for f in findings:
        key = _key_of(f)
        if key is not None:
            seen.add(key)
            changed = _apply(reg, key, f, now) or changed
    for key, b in reg.items():
        if key not in seen and not b["closed"] and _expired(b, now):
            b["closed"] = True
            changed = True
    if len(reg) > MAX_BURSTS:             # lo más viejo, que no sea una ráfaga abierta
        for key in sorted((k for k, b in reg.items() if b["closed"]), key=lambda k: reg[k]["t0"])[:len(reg) - MAX_BURSTS]:
            del reg[key]
    if changed:
        _save()
    return findings


def open_roots() -> list[str]:
    """Las huellas raíz (`fp_key`) de las ventanas abiertas: su incidente sigue vivo aunque, en mitad de una escritura,
    el fichero se vea un momento «limpio» (si no, darlo por ido y que vuelva reabriría la tormenta que esto evita)."""
    return [b["root"] for b in _registry().values() if not b["closed"]]


def due(now: float | None = None) -> bool:
    """¿Hay una ventana vencida sin cerrar? Entonces toca un barrido completo (el aviso de cierre no espera al de respaldo)."""
    now = _now() if now is None else now
    return any(not b["closed"] and _expired(b, now) for b in _registry().values())


def next_deadline(now: float | None = None) -> float | None:
    """Segundos hasta que venza la primera ventana abierta (None si no hay ninguna)."""
    now = _now() if now is None else now
    left = [b["t0"] + WINDOW_S - now for b in _registry().values() if not b["closed"]]
    return max(0.0, min(left)) if left else None
