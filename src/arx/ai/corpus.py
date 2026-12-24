"""Arx · ai.corpus: cada incidente que juzga el operador, guardado para medir cuánto acierta (W0 → fase 2)

Una línea por incidente juzgado en `state/corpus/AAAA-MM.jsonl`: su expediente (ya redactado, nunca sale del
servidor), el modelo, el veredicto, la certeza que calculó el código, la acción propuesta y la decidida, y si se
ejecutó o quedó en sombra. Las etiquetas van aparte (`labels.json`):
  · tú: `arx ai label <id> tp|fp|unsure`;
  · Arx, por tus actos: deshacer lo que hizo el operador es `fp`; autorizar lo que propuso es `tp`.
Con eso, `precision()` dice por modelo cuántas amenazas confirmó y cuántas desmentiste: la cifra que decide si se
ofrece salir de la sombra y si el umbral de 85 se mantiene.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timedelta, timezone

from arx import redact
from arx import config
from arx.textio import textlines, textread

LABELS = ("tp", "fp", "unsure")
_lock = threading.Lock()


def _dir():
    d = config.state_dir() / "corpus"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _labels_path():
    return _dir() / "labels.json"


def record(entry: dict, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    e = {"at": now.isoformat(timespec="seconds"), **entry}
    line = json.dumps(e, ensure_ascii=False, default=str)
    path = _dir() / f"{now:%Y-%m}.jsonl"
    with _lock:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8", errors="backslashreplace") as f:   # un nombre que no es UTF-8
            f.write(line + "\n")


def entries(days: int = 90, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    cut = (now - timedelta(days=days)).isoformat(timespec="seconds")
    out = []
    for path in sorted(_dir().glob("*.jsonl")):
        try:
            for line in textlines(textread(path, encoding="utf-8", errors="replace")):
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
                if str(e.get("at", "")) >= cut:
                    out.append(e)
        except OSError:
            continue
    return out


def labels() -> dict:
    return config.read_json(_labels_path(), {}) or {}


def label(incident_id: str, value: str, by: str = "user", now: datetime | None = None) -> bool:
    """Etiqueta el incidente cuyo id empieza por `incident_id` (el más reciente). False si no hay o el valor no vale."""
    if value not in LABELS or not incident_id:
        return False
    hit = next((e for e in reversed(entries(3650, now)) if str(e.get("id", "")).startswith(incident_id)), None)
    if not hit:
        return False
    now = now or datetime.now(timezone.utc)
    with _lock:
        lab = labels()
        prev = lab.get(hit["id"]) or {}
        if prev.get("by") == "user" and by != "user":
            return False  # lo que dijiste tú no lo pisa una deducción de Arx
        lab[hit["id"]] = {"label": value, "by": by, "at": now.isoformat(timespec="seconds")}
        config.write_json(_labels_path(), lab)
    return True


def label_by_behavior(bfp: str, value: str, by: str) -> int:
    """Etiqueta los incidentes recientes (30 días) de esa huella en los que el operador actuó o propuso."""
    n = 0
    for e in entries(30):
        if e.get("bfp") == bfp and e.get("decided") not in ("none", "keep", None):
            n += label(e["id"], value, by)
    return n


def verdicts_for(bfp: str, limit: int = 5) -> list[dict]:
    lab = labels()
    out = [{"at": redact.cut(e.get("at", ""), 16), "verdict": e.get("verdict"), "certainty": e.get("certainty"),
            "action": e.get("decided"), "label": (lab.get(e.get("id")) or {}).get("label")}
           for e in entries(90) if e.get("bfp") == bfp]
    return out[-limit:]


def precision(days: int = 30, now: datetime | None = None) -> dict:
    """{modelo: {judged, threats, confirmed, refuted, precision}} con lo etiquetado en `days` días."""
    lab = labels()
    out: dict[str, dict] = {}
    for e in entries(days, now):
        m = out.setdefault(str(e.get("model") or "?"), {"judged": 0, "threats": 0, "confirmed": 0, "refuted": 0,
                                                        "benign": 0, "benign_refuted": 0})
        m["judged"] += 1
        tag = (lab.get(e.get("id")) or {}).get("label")
        if e.get("verdict") in ("threat", "suspicion"):
            m["threats"] += 1
            m["confirmed"] += tag == "tp"
            m["refuted"] += tag == "fp"
        elif e.get("verdict") == "benign":
            m["benign"] += 1
            m["benign_refuted"] += tag == "tp"  # dijo benigno y era una amenaza: lo peor
    for m in out.values():
        labeled = m["confirmed"] + m["refuted"]
        m["precision"] = round(100 * m["confirmed"] / labeled) if labeled else None
    return out
