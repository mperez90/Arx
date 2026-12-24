"""Arx · publicpage — lo que Arx hizo en este servidor, para enseñarlo en público (D1, 0.1.0).

`arx metrics --public` da un JSON (`arx.public/1`) con SOLO números y vocabulario fijo: ataques vistos por día y
gravedad, orígenes bloqueados (cuántos, nunca cuáles), cuentas contenidas, acciones automáticas y técnicas de ATT&CK
por su id. Ni IP, ni usuarios, ni rutas, ni nombres de host, ni una línea de texto que un atacante pueda escribir.

`--html` lo pinta como una página estática: sin JavaScript, con CSP estricta (`default-src 'none'` y el estilo por su
hash) y todo escapado. Y `--from FICHERO` valida un JSON llegado de OTRO servidor antes de pintarlo: el señuelo puede
estar en manos de un atacante, así que quien publica (el NAS) no se fía de lo que recibe. Lo que no encaja en el
esquema, con sus tipos y rangos, se rechaza entero; nunca se publica «lo que se pudo leer».
"""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from datetime import datetime, timedelta, timezone

from arx import __version__
from arx.i18n import tr
from arx.modules import treeops

SCHEMA_ID = "arx.public/1"
SEVS = ("low", "med", "high", "crit")
DAY_KEYS = ("incidents", "high", "crit", "blocked", "contained")
TOTAL_KEYS = ("incidents", "high", "crit", "blocked_sources", "accounts_contained", "automatic_actions")
MAX_DAYS = 400
MAX_COUNT = 10_000_000
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_HOUR = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:00Z$")
_VERSION = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?(?:(?:rc|a|b)\d{1,3})?$")
_TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_KIND = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
COVERAGE_URL = "https://github.com/mperez90/Arx/blob/f1-core-mvp/docs/attack-coverage.md"
# avisos del propio trabajo de Arx, no cosas que le pasaron al servidor (señuelo, 10-dic: 11 de 163 «ataques» lo eran):
# una entrada con una llave que la base sellada ya confía (el recolector de supervisión), la vigilancia que se amplía y
# una actualización que se está comprobando. La que no se pudo verificar (update_check crit) sí cuenta: pide a alguien
OWN_NOTICES = ("integrity_watch_added", "login_known")


def _own_notice(e: dict) -> bool:
    fk = e.get("finding_kind")
    return fk in OWN_NOTICES or (fk == "update_check" and e.get("sev") != "crit")


def _ip_of(e: dict) -> str | None:
    rv = e.get("revert")
    if isinstance(rv, dict) and rv.get("ip"):
        return str(rv["ip"])
    return None


def summary(days: int = 30, now: datetime | None = None) -> dict:
    """El resumen público de los últimos `days` días de este servidor."""
    from arx.modules import attack, metrics
    now = now or datetime.now(timezone.utc)
    days = max(1, min(int(days), MAX_DAYS))
    since = now - timedelta(days=days)
    per_day: dict[str, dict[str, int]] = {}
    sev = dict.fromkeys(SEVS, 0)
    techniques: dict[str, int] = {}
    kinds: dict[str, int] = {}
    blocked: set[str] = set()     # solo para contar distintos: nunca sale de aquí
    first = None
    totals = dict.fromkeys(TOTAL_KEYS, 0)
    for e in metrics._events():
        t = metrics._when(e)
        if t is None:
            continue
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        first = t if first is None or t < first else first
        if t < since:
            continue
        d = per_day.setdefault(t.strftime("%Y-%m-%d"), dict.fromkeys(DAY_KEYS, 0))
        kind = e.get("kind")
        if kind == "identity_contained":
            d["contained"] += 1
            totals["accounts_contained"] += 1
            continue
        if kind != "incident" or not e.get("new") or _own_notice(e):
            continue
        s = e.get("sev") if e.get("sev") in SEVS else "low"
        sev[s] += 1
        d["incidents"] += 1
        totals["incidents"] += 1
        if s in ("high", "crit"):
            d[s] += 1
            totals[s] += 1
        if e.get("revert"):
            totals["automatic_actions"] += 1
        ip = _ip_of(e)
        if ip:
            d["blocked"] += 1
            blocked.add(ip)
        fk = str(e.get("finding_kind") or "")
        if _KIND.match(fk):
            kinds[fk] = kinds.get(fk, 0) + 1
        for tid in attack.technique_ids(fk, e.get("target") if isinstance(e.get("target"), dict) else None):
            if _TECH.match(tid):
                techniques[tid] = techniques.get(tid, 0) + 1
    totals["blocked_sources"] = len(blocked)
    # días naturales vigilados dentro de la ventana (con 2 fechas en la tabla, «1 día» confundía); el primero puede ser
    # parcial: nunca más de `days` filas ni días (revisión de código: --days 400 daba 401 y su propia validación fallaba)
    start = max(first, since) if first else None
    covered = min(days, (now.date() - start.date()).days + 1) if start else 0
    for old in sorted(per_day)[:-days]:
        per_day.pop(old)
    return {"schema": SCHEMA_ID, "version": __version__,
            "generated": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:00Z"),   # la hora, no el segundo
            "days": round(covered, 1),
            "per_day": [{"date": k, **v} for k, v in sorted(per_day.items())],
            "totals": totals, "sev": sev,
            "techniques": dict(sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0]))[:200]),
            "kinds": dict(sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0]))[:100])}


def _count(v, where: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= MAX_COUNT:
        raise ValueError(where)
    return v


def validate(obj) -> dict:
    """El JSON de otro servidor, comprobado entero: esquema, tipos, rangos y vocabulario. ValueError si algo no
    encaja (nada a medias). Devuelve una copia con solo lo conocido."""
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA_ID:
        raise ValueError("schema")
    version, generated = obj.get("version"), obj.get("generated")
    if not isinstance(version, str) or not _VERSION.match(version):
        raise ValueError("version")
    if not isinstance(generated, str) or not _HOUR.match(generated):
        raise ValueError("generated")
    days = obj.get("days")
    if isinstance(days, bool) or not isinstance(days, (int, float)) or not 0 <= days <= MAX_DAYS:
        raise ValueError("days")
    rows = obj.get("per_day")
    if not isinstance(rows, list) or len(rows) > MAX_DAYS:
        raise ValueError("per_day")
    per_day, seen = [], set()
    for r in rows:
        if not isinstance(r, dict) or not isinstance(r.get("date"), str) or not _DATE.match(r["date"]) \
                or r["date"] in seen:
            raise ValueError("per_day.date")
        try:
            datetime.strptime(r["date"], "%Y-%m-%d")
        except ValueError:
            raise ValueError("per_day.date") from None
        seen.add(r["date"])
        per_day.append({"date": r["date"], **{k: _count(r.get(k, 0), "per_day." + k) for k in DAY_KEYS}})
    totals = obj.get("totals")
    if not isinstance(totals, dict):
        raise ValueError("totals")
    sev = obj.get("sev")
    if not isinstance(sev, dict) or set(sev) - set(SEVS):
        raise ValueError("sev")
    out = {"schema": SCHEMA_ID, "version": version, "generated": generated, "days": float(days),
           "per_day": sorted(per_day, key=lambda r: r["date"]),
           "totals": {k: _count(totals.get(k, 0), "totals." + k) for k in TOTAL_KEYS},
           "sev": {k: _count(sev.get(k, 0), "sev." + k) for k in SEVS}}
    for field, rx, cap in (("techniques", _TECH, 200), ("kinds", _KIND, 100)):
        m = obj.get(field, {})
        if not isinstance(m, dict) or len(m) > cap or not all(isinstance(k, str) and rx.match(k) for k in m):
            raise ValueError(field)
        out[field] = {k: _count(v, f"{field}.{k}") for k, v in m.items()}
    return out


# ── la página ────────────────────────────────────────────────────────────────
CSS = """
:root{color-scheme:light dark;--fg:#1d2430;--mut:#5b6575;--bg:#fbfcfd;--card:#fff;--line:#e3e7ee;--acc:#1f6feb;
--crit:#c62828;--high:#e65100}
@media (prefers-color-scheme:dark){:root{--fg:#e6e9ef;--mut:#9aa4b2;--bg:#0f1318;--card:#161b22;--line:#2a313c;
--acc:#58a6ff;--crit:#ff6b6b;--high:#ffa657}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;color:var(--fg);
background:var(--bg)}main{max-width:960px;margin:0 auto;padding:28px 20px 48px}h1{font-size:24px;margin:0 0 4px}
h2{font-size:17px;margin:32px 0 10px}p.sub{color:var(--mut);margin:0 0 20px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.card b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.card span{color:var(--mut);font-size:13px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;
overflow:hidden}th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;font-size:14px}
th{color:var(--mut);font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums;width:1%;
white-space:nowrap}td.b{width:40%}.bar{height:8px;border-radius:4px;background:var(--acc);min-width:2px}
.crit{color:var(--crit)}.high{color:var(--high)}a{color:var(--acc)}footer{color:var(--mut);font-size:13px;
margin-top:28px}
""".strip() + "".join(f".w{w}{{width:{w}%}}" for w in range(0, 101, 5))   # anchos por clase: sin style= por fila


def _csp() -> str:
    digest = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    return f"default-src 'none'; style-src 'sha256-{digest}'; img-src 'none'; base-uri 'none'; form-action 'none'"


def _bar_class(width: int) -> str:
    # anchos por clase fija: un style= por fila necesitaría 'unsafe-inline' en la CSP
    return f"w{max(0, min(100, width // 5 * 5))}"


def render(data: dict, title: str = "") -> str:
    """La página estática del resumen (ya validado). Todo lo que se pinta pasa por html.escape."""
    from arx.i18n import lang
    from arx.modules import attack
    e = html.escape
    t = data["totals"]
    cards = [(t["incidents"], tr("attacks and anomalies seen")), (t["high"] + t["crit"], tr("high or critical")),
             (t["blocked_sources"], tr("attacking sources blocked")), (t["accounts_contained"],
                                                                        tr("intrusions contained")),
             (t["automatic_actions"], tr("actions taken on its own"))]
    rows = data["per_day"][-31:]
    peak = max([r["incidents"] for r in rows] + [1])
    days_html = "".join(
        f"<tr><td>{e(r['date'])}</td><td class=n>{r['incidents']}</td>"
        f"<td class='n crit'>{r['crit'] or ''}</td><td class='n high'>{r['high'] or ''}</td>"
        f"<td class=n>{r['blocked'] or ''}</td><td class=n>{r['contained'] or ''}</td>"
        f"<td class=b><div class='bar {_bar_class(round(100 * r['incidents'] / peak))}'></div></td></tr>"
        for r in reversed(rows))
    techs_html = "".join(
        f"<tr><td><a href='https://attack.mitre.org/techniques/{e(tid.replace('.', '/'))}/' rel=noopener>"
        f"{e(tid)}</a></td><td>{e(attack.NAMES.get(tid, ''))}</td><td class=n>{n}</td></tr>"
        for tid, n in data["techniques"].items())
    heading = e(title) if title else e(tr("Arx on a server exposed to the internet"))
    page = f"""<!doctype html>
<html lang="{e(lang())}"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{e(_csp())}">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer">
<title>{heading} · Arx</title><style>{CSS}</style></head><body><main>
<h1>{heading}</h1>
<p class=sub>{e(tr("{d} day(s) watched · Arx {v} · updated {g}", d=f"{data['days']:g}", v=data["version"],
                   g=data["generated"].replace("T", " ").replace("Z", " UTC")))}</p>
<div class=cards>{"".join(f"<div class=card><b>{n}</b><span>{e(label)}</span></div>" for n, label in cards)}</div>
<h2>{e(tr("Day by day"))}</h2>
<table><tr><th>{e(tr("Day"))}</th><th>{e(tr("Seen"))}</th><th>{e(tr("Critical"))}</th><th>{e(tr("High"))}</th>
<th>{e(tr("Blocked"))}</th><th>{e(tr("Contained"))}</th><th></th></tr>{days_html}</table>
<h2>{e(tr("Techniques seen (MITRE ATT&CK)"))}</h2>
{f"<table><tr><th>{e(tr('Technique'))}</th><th></th><th>{e(tr('Times'))}</th></tr>{techs_html}</table>"
 if techs_html else f"<p class=sub>{e(tr('None yet that a finding proves by itself.'))}</p>"}
<footer><p>{e(tr("Only numbers: no addresses, accounts, paths or text written by an attacker leave the server."))}
 <a href="{e(COVERAGE_URL)}" rel=noopener>{e(tr("What Arx detects, measured with Atomic Red Team"))}</a></p></footer>
</main></body></html>
"""
    return page


def run_cli(days: int, html_path: str | None, from_path: str | None, title: str) -> int:
    from arx.redact import printable
    if from_path:
        try:
            with open(from_path, encoding="utf-8", newline="\n") as f:
                data = validate(json.loads(f.read(2_000_000)))
        except json.JSONDecodeError:
            print(tr("⚠ Not published: {path} is not a valid Arx public summary ({why})", path=printable(from_path),
                     why="JSON"))
            return 1
        except (OSError, ValueError) as ex:   # el ValueError de validate nombra el campo (texto nuestro, no del fichero)
            print(tr("⚠ Not published: {path} is not a valid Arx public summary ({why})", path=printable(from_path),
                     why=printable(str(ex)[:60] if isinstance(ex, ValueError) else type(ex).__name__)))
            return 1
    else:
        data = validate(summary(days))
    if not html_path:
        print(json.dumps(data, ensure_ascii=False, indent=1))
        return 0
    page = render(data, title)
    _write(html_path, page)
    print(tr("✓ Page written: {p} ({n} KB; no JavaScript, strict CSP)", p=html_path, n=max(1, len(page) // 1024)))
    return 0


def _write(path: str, text: str) -> None:
    import os
    import tempfile
    d = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".arx-public-", dir=treeops.tmp_dir(path) or d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            treeops.remove(tmp, missing_ok=False)
        except OSError:
            pass
        raise
