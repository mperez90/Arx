"""Arx · exfil — un servicio que de pronto saca muchos más datos de los que nunca sacó (W4, 0.1.0).

Cuánto envía cada servicio lo cuenta el kernel: un contador con nombre por servicio vigilado (`tx_<huella>`) en una
cadena propia de la tabla de Arx (`exfil`, a la que salta la de salida). Arx lo lee una vez por minuto (una sola
llamada a nft para todos) y lo suma en ventanas de 5 minutos.

  · Mientras el perfil del servicio aprende (observando), se anota lo máximo que envió en 5 minutos a cada hora del
    día. Después se sigue ajustando despacio con lo que no es raro (una subida brusca no se aprende sola).
  · Raro es enviar más de FACTOR veces lo aprendido para esa hora (o las de al lado) y más de ABS_MIN, dos ventanas
    seguidas (10 minutos): una copia grande puntual de 1 minuto no salta; un volcado de la base de datos que sale,
    sí.
  · Respuesta: si el servicio atiende la red (lo comprometido suele ser eso), su salida se limita en el kernel a
    1 MB/s durante una hora (sigue funcionando, despacio) y se avisa; se deshace con `arx undo`. Si no la atiende
    (una copia de seguridad, un temporizador), solo el aviso.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
import time
from datetime import datetime

from arx import config
from arx.i18n import tr

CHAIN = "exfil"
WINDOW_S = 300
READ_EVERY_S = 60
SUSTAIN = 2
FACTOR = 5
ABS_MIN = 200 * 1024 * 1024
LIMIT = "1 mbytes/second"
LIMIT_TTL_MIN = 60
DECAY = 0.995                 # lo aprendido baja muy despacio si no se repite
MAX_SERVICES = 200
_PATH_RE = re.compile(r"^[A-Za-z0-9@_.:\\/-]{1,200}\.service$")


def counter_name(path: str) -> str:
    return "tx_" + hashlib.sha256(path.encode()).hexdigest()[:12]


def _state_path():
    return config.state_dir() / "exfil.json"


def _nft(text: str):
    from arx.modules import response

    def run():
        return subprocess.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=15)
    return response.own_change(run)


def rules_text(paths: list[str], present: str) -> str:
    """Contadores y reglas que faltan (nunca se recarga lo que ya está: los contadores no se reinician)."""
    lines = []
    if f"chain {CHAIN} " not in present:
        lines.append(f"add chain inet arx {CHAIN}")
    if f"jump {CHAIN}" not in present:
        lines.append(f"add rule inet arx output jump {CHAIN}")
    for p in paths[:MAX_SERVICES]:
        name = counter_name(p)
        if f"counter {name} " not in present:
            lines.append(f"add counter inet arx {name}")
        if f'counter name "{name}"' not in present and f"counter name {name}" not in present:
            lines.append(f'add rule inet arx {CHAIN} socket cgroupv2 level 2 "{p}" counter name "{name}"')
    return "\n".join(lines) + ("\n" if lines else "")


def read_counters() -> dict[str, int] | None:
    try:
        r = subprocess.run(["nft", "-j", "list", "counters", "table", "inet", "arx"], capture_output=True, text=True,
                           timeout=15)
        data = json.loads(r.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return None
    out = {}
    for item in data.get("nftables") or []:
        c = item.get("counter") if isinstance(item, dict) else None
        if isinstance(c, dict) and str(c.get("name", "")).startswith("tx_"):
            out[c["name"]] = int(c.get("bytes") or 0)
    return out


def _threshold(svc: dict, hour: int) -> float:
    hours = svc.get("hours") or {}
    learned = max(float(hours.get(str((hour + d) % 24), 0)) for d in (-1, 0, 1))
    return max(ABS_MIN, FACTOR * learned)


def step(services: dict[str, dict], counters: dict[str, int], st: dict, now: float, hour: int,
         exposed: set[str]) -> list[dict]:
    """Una lectura: suma a la ventana de cada servicio y, al cerrarla, aprende o juzga. Devuelve hallazgos."""
    findings = []
    prev = st.setdefault("prev", {})
    svcs = st.setdefault("svc", {})
    for path, subject in services.items():
        name = counter_name(path)
        if name not in counters:
            continue
        cur = counters[name]
        delta = cur - prev.get(name, cur)
        prev[name] = cur
        if delta < 0:   # la tabla se recreó: el contador volvió a cero
            delta = cur
        s = svcs.setdefault(path, {"hours": {}, "acc": 0, "start": now, "streak": 0, "sent": 0})
        s["acc"] += delta
        if now - s["start"] < WINDOW_S:
            continue
        window, s["acc"], s["start"] = s["acc"], 0, now
        h = str(hour)
        learned = float(s["hours"].get(h, 0))
        if subject.get("status") == "observing":
            s["hours"][h] = max(learned, window)
            s["streak"] = 0
            continue
        if window > _threshold(s, hour):
            s["streak"] += 1
            s["sent"] += window
            if s["streak"] >= SUSTAIN:
                unit = path.rsplit("/", 1)[-1]
                findings.append({
                    "kind": "exfiltration", "sev": "high",
                    "detail": tr("{unit} sent {mb} MB in the last {mins} min; at this hour it never sent more than "
                                 "{lmb} MB in 5 min", unit=unit, mb=round(s["sent"] / 1048576),
                                 mins=s["streak"] * WINDOW_S // 60, lmb=round(learned / 1048576, 1)),
                    "why": tr("a service suddenly sending far more data than ever: data leaving (a database dump, "
                              "stolen files) looks like this"),
                    "target": {"unit": unit, "cgroup": path, "bytes": s["sent"], "exposed": unit in exposed},
                    "fp_key": f"exfiltration|{path}"})
                s["streak"], s["sent"] = 0, 0
        else:
            s["streak"], s["sent"] = 0, 0
            if window < 2 * max(learned, 1):   # lo normal ajusta lo aprendido; una subida brusca, no
                s["hours"][h] = max(window, learned * DECAY)
    return findings


def sweep(now: float | None = None) -> list[dict]:
    """Desde el barrido del guardián: como mucho una lectura por minuto."""
    from arx.modules import noexec, profile, response
    now = time.time() if now is None else now
    if not (response._is_linux_root() and response._nft_available()):
        return []
    st = config.read_json(_state_path(), {}) or {}
    if now - float(st.get("read_at") or 0) < READ_EVERY_S:
        return []
    subjects = {p: s for p, s in ((profile.load().get("subjects") or {}).items())
                if _PATH_RE.match(p) and s.get("status") in ("observing", "watching")}
    if not subjects or not response._nft_setup():
        return []
    try:
        present = subprocess.run(["nft", "list", "table", "inet", "arx"], capture_output=True, text=True,
                                 timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = rules_text(sorted(subjects), present)
    if text:
        _nft(text)
    counters = read_counters()
    if counters is None:
        return []
    try:
        exposed = set(noexec.exposed_units())
    except Exception:  # noqa: BLE001
        exposed = set()
    findings = step(subjects, counters, st, now, datetime.now().hour, exposed)
    st["read_at"] = now
    config.write_json(_state_path(), st)
    return findings


# ── la respuesta: limitar la salida de ese servicio (en response) ─────────────
def limit(path: str) -> tuple[str, dict | None]:
    if not _PATH_RE.match(path):
        return tr("invalid service: nothing limited"), None
    tag = "arx-exfil-" + counter_name(path)[3:]
    r = _nft(f'add rule inet arx {CHAIN} socket cgroupv2 level 2 "{path}" limit rate over {LIMIT} drop '
             f'comment "{tag}"\n')
    if getattr(r, "returncode", 1) != 0:
        return tr("nft could not limit {unit}", unit=path.rsplit("/", 1)[-1]), None
    try:
        listing = subprocess.run(["nft", "-a", "list", "chain", "inet", "arx", CHAIN], capture_output=True, text=True,
                                 timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        listing = ""
    m = re.search(rf'comment "{re.escape(tag)}" # handle (\d+)', listing)
    revert = {"tool": "nft_exfil", "handle": int(m.group(1)) if m else None, "tag": tag, "path": path}
    return tr("outbound traffic of {unit} limited to {lim} for {ttl} min (it keeps working, slowly)",
              unit=path.rsplit("/", 1)[-1], lim=LIMIT, ttl=LIMIT_TTL_MIN), revert
