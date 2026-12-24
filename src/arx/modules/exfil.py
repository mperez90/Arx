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
  · Y el día entero (0.1.2): lo enviado en las últimas 24 horas, respuestas incluidas, frente al día más alto del
    servicio. Es otro aviso (`egress_volume`), medio y sin límite de salida; `volume` hace lo mismo por actor y destino.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime

from arx import config, runcmd
from arx.i18n import tr
from arx.statelock import serialized

CHAIN = "exfil"
WINDOW_S = 300
READ_EVERY_S = 60
RULES_EVERY_S = 600   # el repaso de las reglas aunque nada parezca cambiado
SUSTAIN = 2
FACTOR = 5
ABS_MIN = 200 * 1024 * 1024
LIMIT = "1 mbytes/second"
LIMIT_TTL_MIN = 60
DECAY = 0.995                 # lo aprendido baja muy despacio si no se repite
MAX_SERVICES = 200
DAY_MIN = 1 << 30             # el día entero: por debajo, nada
DAY_MIN_EXPOSED = 5 << 30     # en un servicio que atiende la red, sus respuestas también cuentan y varían más
_PATH_RE = re.compile(r"^[A-Za-z0-9@_.:\\/-]{1,200}\.service$")


def level_of(path: str) -> int:
    """El nivel de un cgroup por su ruta (system.slice/x.service: 2)."""
    return path.count("/") + 1


def counter_name(path: str) -> str:
    return "tx_" + hashlib.sha256(os.fsencode(path)).hexdigest()[:12]


def _state_path():
    return config.state_dir() / "exfil.json"


def _nft(text: str):
    from arx.modules import response

    def run():
        return runcmd.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=15)
    return response.own_change(run)


CGROUP_ROOT = "/sys/fs/cgroup"
# una regla de contador por servicio, con el inodo del cgroup para el que se creó en su comentario
_RULE_RE = re.compile(r'counter name "?(tx_[0-9a-f]{12})"?(?: comment "arx-tx (\d+)")? # handle (\d+)')

_JUMP_RE = re.compile(rf"^\s*jump {CHAIN} # handle (\d+)", re.MULTILINE)


def cgroup_ino(path: str) -> int | None:
    """El inodo (= id) del cgroup del servicio ahora; None si no está en marcha."""
    from arx.modules import selfprotect
    try:   # desde la copia del árbol: un montaje encima no le da a la regla el id de otro cgroup
        return selfprotect._cg_stat(f"{CGROUP_ROOT}/{path}").st_ino
    except OSError:
        return None


def rules_plan(paths: list[str], present: str, ino_of=cgroup_ino) -> tuple[list[str], list[str]]:
    """(lo común, una orden por servicio) que falta o hay que rehacer. `present`: `nft -a -t list table inet arx`.

    `socket cgroupv2` resuelve la ruta al id del cgroup al AÑADIR la regla: un servicio que no está en marcha no
    se puede contar (y en una sola transacción tumbaba las de todos), y uno que se reinició tiene otro cgroup, así
    que su regla vieja deja de contar sin decir nada. Cada regla lleva el inodo para el que se creó; si el de ahora
    es otro, se borra y se pone de nuevo. El contador con nombre sigue: lo contado no se pierde."""
    common = []
    if f"chain {CHAIN} " not in present:
        common.append(f"add chain inet arx {CHAIN}")
    if f"jump {CHAIN}" not in present:
        common.append(f"add rule inet arx output jump {CHAIN}")
    # una regla repetida cuenta dos veces: queda la primera
    common += [f"delete rule inet arx output handle {h}" for h in _JUMP_RE.findall(present)[1:]]
    have: dict[str, list[tuple[int | None, int]]] = {}
    for m in _RULE_RE.finditer(present):
        have.setdefault(m.group(1), []).append((int(m.group(2)) if m.group(2) else None, int(m.group(3))))
    per = []
    for p in paths[:MAX_SERVICES]:
        ino = ino_of(p)
        if ino is None:
            continue
        name = counter_name(p)
        rules = have.get(name, [])
        good = next((h for i, h in rules if i == ino), None)
        ops = [f"delete rule inet arx {CHAIN} handle {h}" for _i, h in rules if h != good]
        if good is None:
            if f"counter {name} " not in present:
                ops.append(f"add counter inet arx {name}")
            ops.append(f'add rule inet arx {CHAIN} socket cgroupv2 level {level_of(p)} "{p}" counter name "{name}" '
                       f'comment "arx-tx {ino}"')
        if ops:
            per.append("\n".join(ops) + "\n")
    return common, per


def rules_text(paths: list[str], present: str, ino_of=cgroup_ino) -> str:
    common, per = rules_plan(paths, present, ino_of)
    return "".join([("\n".join(common) + "\n") if common else ""] + per)


def apply_rules(paths: list[str], present: str, ino_of=cgroup_ino) -> int:
    """Lo que falta, en una transacción; si falla (un servicio paró entre medias), servicio a servicio. Devuelve
    cuántas órdenes de servicio quedaron sin aplicar."""
    common, per = rules_plan(paths, present, ino_of)
    if not common and not per:
        return 0
    head = ("\n".join(common) + "\n") if common else ""
    if getattr(_nft(head + "".join(per)), "returncode", 1) == 0:
        return 0
    if head and getattr(_nft(head), "returncode", 1) != 0:
        return len(per)
    return sum(1 for text in per if getattr(_nft(text), "returncode", 1) != 0)


def read_counters() -> dict[str, int] | None:
    from arx.modules import nftnl
    got = nftnl.counters()
    if got is nftnl.ABSENT:
        return {}
    if got is not None:   # por netlink, sin lanzar nft
        return {name: b for name, (b, _p) in got.items() if name.startswith("tx_")}
    try:
        r = runcmd.run(["nft", "-j", "list", "counters", "table", "inet", "arx"], capture_output=True, text=True,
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


def _day(path: str, s: dict, window: int, learning: bool, now: float, exposed: bool, known) -> dict | None:
    """El día entero de un servicio: suma la ventana y, si las últimas 24 h pasan de FACTOR veces su día más alto (y del
    suelo), el hallazgo. Un servicio que aún no tiene una semana de días apuntados se compara también con lo aprendido por
    horas, que es más: 12 ventanas como la mayor de cada hora."""
    from arx.modules import egressbook, volume
    e = s.setdefault("day", {"first": round(now), "h": {}})
    k = str(int(now // 3600))
    e["h"][k] = int(e["h"].get(k, 0)) + window
    total = volume.day(e, now)
    unit = path.rsplit("/", 1)[-1]
    pair = f"unit:{unit}|{ALL_TRAFFIC}"
    learned = int(e.get("max") or 0)
    if now - float(e.get("first") or now) < volume.SETTLED_S:
        learned = max(learned, int(12 * sum((s.get("hours") or {}).values())))
    floor = DAY_MIN_EXPOSED if exposed else DAY_MIN
    if total >= max(volume.GRID[0][1] * volume.GB, volume.GRID[0][0] * learned):   # lo aceptado, solo si puede cambiar algo
        learned = max(learned, volume.accepted_max(known() if callable(known) else known).get(pair, 0))
    over = not learning and total >= max(floor, FACTOR * learned)
    egressbook.measure("day", pair, [f"{f}x{g}G" for f, g in volume.GRID if total >= max(g * volume.GB, f * learned)], now,
                       day=total, max=learned, exposed=exposed, verdict="learned" if learning else "told" if over else "short")
    volume.settle(e, total, learning, now)
    if not volume.ripe(e, total, over, now) or not volume.anew(e, total, now):
        return None
    item = volume.item_of(pair, total)
    return {"kind": "egress_volume", "sev": "med", "set": volume.SET_KEY, "item": item,
            "detail": tr("{unit} sent {gb} GB in the last 24 h, answers included; its highest day was {top} GB", unit=unit,
                         gb=round(total / volume.GB, 1), top=round(learned / volume.GB, 2)),
            "why": tr("a copy of the data leaving slowly looks like this, and so does the first run of a new backup. If it is "
                      "yours: arx accept (it takes a day of that size as normal)"),
            "target": {"principal": f"unit:{unit}", "unit": unit, "cgroup": path, "bytes": total, "learned": learned,
                       "exposed": exposed},
            "fp_key": f"egress_volume|{item}"}


ALL_TRAFFIC = "all"


def step(services: dict[str, dict], counters: dict[str, int], st: dict, now: float, hour: int,
         exposed: set[str], known=()) -> list[dict]:
    """Una lectura: suma a la ventana de cada servicio y, al cerrarla, aprende o juzga. Devuelve hallazgos. `known`: los
    días que ya se aceptaron (volume.SET_KEY), o cómo saberlos."""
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
        whole = _day(path, s, window, subject.get("status") == "observing", now, path.rsplit("/", 1)[-1] in exposed, known)
        if whole:
            findings.append(whole)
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


@serialized("exfil", soft=True)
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
    # Las reglas solo se repasan (`nft -a -t list table`, un proceso más) si algo pudo cambiar: otro cgroup (un servicio
    # reiniciado o nuevo), un contador que falta (la tabla se vació) o cada RULES_EVERY_S. En reposo, un solo `nft`
    # por minuto (rc3 en Rocky 9: dos, parte de los 0,70 % de CPU en reposo).
    paths = sorted(subjects)[:MAX_SERVICES]
    inos = {p: i for p in paths if (i := cgroup_ino(p)) is not None}
    counters = read_counters()
    if counters is None:
        return []
    stale = (st.get("inos") != {p: i for p, i in inos.items()} or now - float(st.get("rules_at") or 0) >= RULES_EVERY_S
             or any(counter_name(p) not in counters for p in inos))
    if stale:
        from arx.modules import netcover
        present = netcover._present()
        if present is None:   # sin saber qué hay, nada: las reglas quedarían dos veces y contarían doble
            return []
        st["unapplied"] = apply_rules(sorted(subjects), present)
        st["inos"], st["rules_at"] = inos, now
        counters = read_counters() if st["unapplied"] or any(counter_name(p) not in counters for p in inos) \
            else counters
        if counters is None:
            return []
    from arx.modules.selfprofile import section
    try:
        with section("exfil.exposed_units"):
            exposed = set(noexec.exposed_units())
    except Exception:  # noqa: BLE001
        exposed = set()
    from arx.modules import baseline, volume
    findings = step(subjects, counters, st, now, datetime.now().hour, exposed,
                    lambda: ((baseline.load() or {}).get("sets") or {}).get(volume.SET_KEY) or ())
    st["read_at"] = now
    config.write_json(_state_path(), st, soft=True)
    return findings


# ── la respuesta: limitar la salida de ese servicio (en response) ─────────────
def tag_of(path: str) -> str:
    """El comentario de la regla de límite de ese servicio: por él se encuentra su handle (03-H8, reconcile)."""
    return "arx-exfil-" + counter_name(path)[3:]


def limit_rules() -> dict[str, int] | None:
    """{comentario: handle} de las reglas de límite de Arx en la cadena de exfiltración; {} si la cadena (o la tabla)
    no existe; None si no se pudo leer (revisión N6: «no está» y «no se sabe» son cosas distintas)."""
    try:
        r = runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", CHAIN], capture_output=True, text=True,
                           timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return {} if re.search(r"No such file|does not exist", r.stderr or "") else None
    return {m.group(1): int(m.group(2))
            for m in re.finditer(r'comment "(arx-exfil-[A-Za-z0-9_]+)" # handle (\d+)', r.stdout or "")}


def find_handle(tag: str) -> int | bool | None:
    """El handle de la regla con ese comentario; False si no está; None si no se sabe."""
    rules = limit_rules()
    if rules is None:
        return None
    return rules.get(tag, False)


def handle_of(tag: str) -> int | None:
    """El handle de la regla con ese comentario, o None (no está o no se sabe: ver find_handle)."""
    h = find_handle(tag)
    return h if isinstance(h, int) and not isinstance(h, bool) else None


def limit(path: str) -> tuple[str, dict | None]:
    if not _PATH_RE.match(path):
        return tr("invalid service: nothing limited"), None
    tag = tag_of(path)
    # al PRINCIPIO de la cadena, antes del contador: lo que se descarta no se cuenta como enviado (lab de red: con el
    # límite detrás, el contador sumaba lo descartado y las retransmisiones, y un servicio ya limitado seguía
    # pareciendo una fuga activa)
    r = _nft(f'insert rule inet arx {CHAIN} socket cgroupv2 level {level_of(path)} "{path}" limit rate over {LIMIT} drop '
             f'comment "{tag}"\n')
    if getattr(r, "returncode", 1) != 0:
        return tr("nft could not limit {unit}", unit=path.rsplit("/", 1)[-1]), None
    try:
        listing = runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", CHAIN], capture_output=True, text=True,
                                 timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        listing = ""
    m = re.search(rf'comment "{re.escape(tag)}" # handle (\d+)', listing)
    revert = {"tool": "nft_exfil", "handle": int(m.group(1)) if m else None, "tag": tag, "path": path}
    return tr("outbound traffic of {unit} limited to {lim} for {ttl} min (it keeps working, slowly)",
              unit=path.rsplit("/", 1)[-1], lim=LIMIT, ttl=LIMIT_TTL_MIN), revert
