"""Arx · vulns: el vigía de vulnerabilidades, capa 1 (C1, 0.1.0)

Qué hay instalado aquí que tiene una vulnerabilidad conocida, cuál se está explotando de verdad, cuál toca a un servicio
que escucha en la red y con qué versión se arregla. Determinista y en local: la IA no es la fuente de verdad (lo es el
dato publicado por la distribución), y nada de este servidor sale de él.

Fuentes (se descargan; nunca se manda un nombre de paquete ni una versión):
  · OSV.dev por versión de la distribución (Debian:13, Ubuntu:24.04:LTS…; Rocky Linux y AlmaLinux): las versiones que
    arreglan cada aviso en ESTA rama (con los backports: nunca la versión del proyecto original). La primera vez, el
    `all.zip` entero leído entrada a entrada a un índice SQLite (solo lo que hace falta: paquete, desde, hasta); luego,
    solo lo que cambió (`modified_id.csv`), uno a uno.
  · CISA KEV: lo que se está explotando de verdad. EPSS (FIRST): la probabilidad de que se explote en 30 días.

Cotejo: cada paquete instalado, por su paquete FUENTE (así publica Debian, Ubuntu y RHEL), con la comparación de su
gestor (pkgver). Expuesto: lo que escucha en la red lo sirve un binario de ese paquete fuente.

Prioridad (0-100): explotado (KEV) 45 · expuesto 20 · EPSS × 25 · gravedad publicada hasta 10, y la mitad si no hay
arreglo publicado (no hay qué instalar: se dice, y el operador IA puede proponer cómo mitigarlo).

Avisos: un KEV en un servicio expuesto, crítico (con «actualizar» como acción de nivel 2: con tu palabra, desde el
repositorio de tu distribución, comprobando el servicio después y volviendo atrás si falla); un KEV no expuesto o un
EPSS alto expuesto, alto. Lo demás, en `arx vulns`.

La actualización (`arx vulns update`, una vez al día desde el guardián) corre en su propio proceso, en el slice de
mantenimiento de Arx: su memoria y su CPU no son las del guardián.
"""
from __future__ import annotations

import contextlib
import csv
import gzip
import json
import os
import re
import sqlite3
import time
import urllib.request
import zipfile

from arx import config, runcmd
from arx.i18n import tr
from arx.textio import textlines
from arx.statelock import serialized
from arx.modules import statsig, treeops

OSV = "https://osv-vulnerabilities.storage.googleapis.com"
UBUNTU_OVAL = "https://security-metadata.canonical.com/oval"
# CISA está detrás de Akamai, que niega las IP de centros de datos (403 desde la nube): su espejo oficial en GitHub
KEV_URLS = ("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json")
EPSS_URLS = ("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
             "https://epss.cyentia.com/epss_scores-current.csv.gz")
EVERY_S = 24 * 3600
TIMEOUT_S = 120
INCREMENTAL_MAX = 1500          # más cambios que esto: el zip entero otra vez
ZIP_MAX = 400 << 20
UA = "arx-vulns/1 (+https://github.com)"


def _dir():
    d = config.state_dir() / "vulns"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


def settings(cfg: dict | None) -> dict:
    v = (cfg or {}).get("vulns") or {}
    return {"enabled": v.get("enabled") is True}


# ── qué distribución ─────────────────────────────────────────────────────────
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


def ecosystem(rel: dict | None = None) -> dict | None:
    """{dir, eco, kind} de OSV para este sistema, o None si OSV no lo cubre."""
    rel = os_release() if rel is None else rel
    ident, ver = rel.get("ID", ""), rel.get("VERSION_ID", "")
    major = ver.split(".")[0]
    # Lab C1: los zip por versión de OSV («Debian:13/all.zip») están parados (Debian 13 sin un solo aviso de 2026: no
    # vio el arreglo de dbus que apt ya tenía); los de la raíz de cada distribución, al día. Ubuntu, la excepción: su
    # zip de raíz pesa casi 1 GB; su OVAL oficial por versión (los USN con la versión de cada binario que arregla) son
    # 2 MB.
    if ident == "debian" and major.isdigit():
        return {"source": "osv", "dir": "Debian", "top": "Debian", "eco": f"Debian:{major}", "kind": "dpkg",
                "by": "source"}
    if ident == "ubuntu" and re.fullmatch(r"\d\d\.\d\d", ver):
        lts = ":LTS" if ver.endswith(".04") and int(ver[:2]) % 2 == 0 else ""
        code = rel.get("VERSION_CODENAME") or rel.get("UBUNTU_CODENAME") or ""
        if not re.fullmatch(r"[a-z]{3,20}", code):
            return None
        return {"source": "oval", "url": f"{UBUNTU_OVAL}/com.ubuntu.{code}.usn.oval.xml.bz2",
                "eco": f"Ubuntu:{ver}{lts}", "kind": "dpkg", "by": "binary"}
    if ident == "rocky" and major.isdigit():
        return {"source": "osv", "dir": "Rocky Linux", "top": "Rocky Linux", "eco": f"Rocky Linux:{major}",
                "kind": "rpm", "by": "source"}
    if ident == "almalinux" and major.isdigit():
        return {"source": "osv", "dir": "AlmaLinux", "top": "AlmaLinux", "eco": f"AlmaLinux:{major}", "kind": "rpm",
                "by": "source"}
    return None


# ── descargas ────────────────────────────────────────────────────────────────
def _fetch(url: str, dest, etag_key: str, state: dict, max_bytes: int = ZIP_MAX) -> bool:
    """Descarga si cambió (ETag / Last-Modified). True si hay algo nuevo en `dest`."""
    req = urllib.request.Request(url.replace(" ", "%20"), headers={"User-Agent": UA})
    old = state.get(etag_key) or {}
    if old.get("etag") and os.path.exists(dest):
        req.add_header("If-None-Match", old["etag"])
    if old.get("modified") and os.path.exists(dest):
        req.add_header("If-Modified-Since", old["modified"])
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            n = 0
            with config.writing(dest) as f:   # en el disco antes de apuntar su etiqueta: con ella no se vuelve a bajar
                while chunk := r.read(1 << 20):
                    n += len(chunk)
                    if n > max_bytes:
                        raise OSError("too big")
                    f.write(chunk)
            state[etag_key] = {"etag": r.headers.get("ETag"), "modified": r.headers.get("Last-Modified"),
                               "at": time.time()}
            return True
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return False
        raise


def _fetch_any(urls, dest, key: str, state: dict) -> bool:
    """La primera fuente que conteste (la oficial, y si niega, su espejo oficial)."""
    last = None
    for url in urls:
        try:
            return _fetch(url, dest, key, state, 64 << 20)
        except (OSError, ValueError) as e:
            last = e
    if os.path.exists(dest):
        return False   # se queda la de ayer: mejor que nada
    raise last or OSError("no source")


def _get_text(url: str) -> str:
    req = urllib.request.Request(url.replace(" ", "%20"), headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
        return r.read(64 << 20).decode("utf-8", "replace")


# ── el índice de OSV ─────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS vuln (id TEXT PRIMARY KEY, aliases TEXT, summary TEXT, severity REAL, modified TEXT);
CREATE TABLE IF NOT EXISTS affected (pkg TEXT, vid TEXT, introduced TEXT, fixed TEXT, last TEXT);
CREATE INDEX IF NOT EXISTS affected_pkg ON affected (pkg);
CREATE INDEX IF NOT EXISTS affected_vid ON affected (vid);
"""
_CVSS_W = {"AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}, "AC": {"L": 0.77, "H": 0.44},
           "UI": {"N": 0.85, "R": 0.62}, "C": {"H": 0.56, "L": 0.22, "N": 0}, "I": {"H": 0.56, "L": 0.22, "N": 0},
           "A": {"H": 0.56, "L": 0.22, "N": 0}}


def cvss3(vector: str) -> float | None:
    """La puntuación base de un vector CVSS v3.x (la fórmula publicada por FIRST)."""
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        scope = m["S"]
        pr = {"N": 0.85, "L": 0.62 if scope == "U" else 0.68, "H": 0.27 if scope == "U" else 0.5}[m["PR"]]
        iss = 1 - (1 - _CVSS_W["C"][m["C"]]) * (1 - _CVSS_W["I"][m["I"]]) * (1 - _CVSS_W["A"][m["A"]])
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _CVSS_W["AV"][m["AV"]] * _CVSS_W["AC"][m["AC"]] * pr * _CVSS_W["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    raw = min(impact + expl, 10) if scope == "U" else min(1.08 * (impact + expl), 10)
    return float(int(raw * 10 + (0 if raw * 10 == int(raw * 10) else 1))) / 10   # redondeo hacia arriba a 1 decimal


def _severities(entry: dict) -> list[dict]:
    """Las severidades publicadas: las del aviso y, en los USN de Ubuntu, las de cada CVE (database_specific)."""
    out = list(entry.get("severity") or [])
    for aff in entry.get("affected") or []:
        for c in ((aff.get("database_specific") or {}).get("cves_map") or {}).get("cves") or []:
            out += c.get("severity") or []
    return [s for s in out if isinstance(s, dict)]


def _severity(entry: dict) -> float | None:
    best = None
    for s in _severities(entry):
        if str(s.get("type", "")).startswith("CVSS_V3"):
            got = cvss3(str(s.get("score") or ""))
            if got is not None and (best is None or got > best):
                best = got
    return best


def negligible(entry: dict, aff: dict) -> bool:
    """Lo que la propia distribución da por sin importancia: Debian «unimportant», Ubuntu «negligible»."""
    if str((aff.get("ecosystem_specific") or {}).get("urgency") or "").lower() == "unimportant":
        return True
    pr = [str(s.get("score") or "").lower() for s in _severities(entry) if s.get("type") == "Ubuntu"]
    return bool(pr) and all(p == "negligible" for p in pr)


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")


def _ingest(db: sqlite3.Connection, entry: dict, eco: str) -> None:
    vid = str(entry.get("id") or "")
    if not vid:
        return
    rows = []
    for aff in entry.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != eco or not pkg.get("name") or negligible(entry, aff):
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") != "ECOSYSTEM":
                continue
            intro = fixed = last = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    if intro is not None or fixed is not None or last is not None:
                        rows.append((pkg["name"], vid, intro, fixed, last))
                        fixed = last = None
                    intro = str(ev["introduced"])
                elif "fixed" in ev:
                    fixed = str(ev["fixed"])
                elif "last_affected" in ev:
                    last = str(ev["last_affected"])
            if intro is not None or fixed is not None or last is not None:
                rows.append((pkg["name"], vid, intro, fixed, last))
    db.execute("DELETE FROM affected WHERE vid = ?", (vid,))
    if not rows:
        db.execute("DELETE FROM vuln WHERE id = ?", (vid,))
        return
    names = [vid, *(entry.get("aliases") or []), *(entry.get("upstream") or [])]
    aliases = sorted({m.group(0) for a in names if isinstance(a, str) for m in _CVE_RE.finditer(a)})
    db.execute("INSERT OR REPLACE INTO vuln VALUES (?, ?, ?, ?, ?)",
               (vid, json.dumps(aliases), str(entry.get("summary") or entry.get("details") or "")[:300],
                _severity(entry), str(entry.get("modified") or "")))
    db.executemany("INSERT INTO affected VALUES (?, ?, ?, ?, ?)", rows)


@contextlib.contextmanager
def _new_index(db_path: str):
    """Un índice vacío en un fichero aparte. Al acabar el bloque queda en el disco (sqlite lo asegura al confirmar) y sustituye al
    anterior; si algo falla, el anterior sigue y del nuevo no queda nada."""
    tmp = str(treeops.temp_for(db_path, f"{os.path.basename(db_path)}.new"))
    with contextlib.suppress(FileNotFoundError):
        treeops.remove(tmp, missing_ok=False)
    try:
        with contextlib.closing(sqlite3.connect(tmp)) as db:
            db.executescript(SCHEMA)
            yield db
            db.commit()
        os.replace(tmp, db_path)
    except BaseException:
        for left in (tmp, tmp + "-journal"):
            with contextlib.suppress(OSError):
                treeops.remove(left, missing_ok=False)
        raise
    config._fsync_dir(os.path.dirname(db_path) or ".")


def build_index(zip_path: str, db_path: str, eco: str) -> int:
    """Del `all.zip` a un índice nuevo (en un fichero aparte que sustituye al anterior)."""
    n = 0
    with zipfile.ZipFile(zip_path) as z, _new_index(db_path) as db:
        for info in z.infolist():
            if not info.filename.endswith(".json") or info.file_size > 8 << 20:
                continue
            try:
                entry = json.loads(z.read(info))
            except ValueError:
                continue
            _ingest(db, entry, eco)
            n += 1
            if n % 5000 == 0:
                db.commit()
    return n


_OVAL_SEV = {"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 3.0}


def build_oval(path: str, db_path: str) -> int:
    """Del OVAL de USN de Ubuntu (bz2) al mismo índice: un aviso por USN, una fila por binario y la versión que lo
    arregla («less than»). Leído en flujo: cada elemento se suelta en cuanto se ha leído."""
    import bz2
    import xml.etree.ElementTree as ET
    defs, tests, objs, states, variables = [], {}, {}, {}, {}

    def local(tag):
        return tag.rsplit("}", 1)[-1]
    with bz2.open(path, "rb") as f:
        for _ev, el in ET.iterparse(f, events=("end",)):
            tag = local(el.tag)
            if tag == "definition":
                if el.get("class") == "patch":
                    refs = [r for r in el.iter() if local(r.tag) == "reference"]
                    usn = next((r.get("ref_id") for r in refs if r.get("source") == "USN"), None)
                    cves = sorted({r.get("ref_id") for r in refs if r.get("source") == "CVE" and r.get("ref_id")})
                    title = next((t.text or "" for t in el.iter() if local(t.tag) == "title"), "")
                    sev = next(((s.text or "").strip().lower() for s in el.iter() if local(s.tag) == "severity"), "")
                    trefs = [c.get("test_ref") for c in el.iter() if local(c.tag) == "criterion" and c.get("test_ref")]
                    if usn and trefs:
                        defs.append((usn, cves, title[:300], _OVAL_SEV.get(sev), trefs))
                el.clear()
            elif tag == "dpkginfo_test":
                o = next((c.get("object_ref") for c in el if local(c.tag) == "object"), None)
                s = next((c.get("state_ref") for c in el if local(c.tag) == "state"), None)
                tests[el.get("id")] = (o, s)
                el.clear()
            elif tag == "dpkginfo_object":
                name = next((c for c in el if local(c.tag) == "name"), None)
                if name is not None:
                    objs[el.get("id")] = ("var", name.get("var_ref")) if name.get("var_ref") else \
                        ("name", (name.text or "").strip())
                el.clear()
            elif tag == "dpkginfo_state":
                evr = next((c for c in el if local(c.tag) == "evr"), None)
                if evr is not None and (evr.get("operation") or "") == "less than":
                    states[el.get("id")] = (evr.text or "").strip()
                el.clear()
            elif tag == "constant_variable":
                variables[el.get("id")] = [(v.text or "").strip() for v in el if local(v.tag) == "value"]
                el.clear()
    n = 0
    with _new_index(db_path) as db:
        for usn, cves, title, sev, trefs in defs:
            rows = []
            for t in trefs:
                o, s = tests.get(t, (None, None))
                fixed = states.get(s)
                kind, ref = objs.get(o, (None, None))
                names = variables.get(ref, []) if kind == "var" else [ref] if kind == "name" else []
                rows += [(name, usn, None, fixed, None) for name in names if name and fixed]
            if rows:
                db.execute("INSERT OR REPLACE INTO vuln VALUES (?, ?, ?, ?, ?)", (usn, json.dumps(cves), title, sev, ""))
                db.executemany("INSERT INTO affected VALUES (?, ?, ?, ?, ?)", rows)
                n += 1
    return n


def apply_modified(db_path: str, csv_text: str, since: str, eco: str, base_url: str,
                   fetch=None) -> int | None:
    """Lo que cambió desde `since` (`modified_id.csv`: «fecha,id», lo más nuevo primero), uno a uno. None si son
    demasiados (mejor el zip entero)."""
    changed = []
    for line in textlines(csv_text):
        stamp, _, vid = line.partition(",")
        if not vid or stamp <= since:
            break
        changed.append(vid.strip())
    if len(changed) > INCREMENTAL_MAX:
        return None
    fetch = fetch or (lambda url: json.loads(urllib.request.urlopen(
        urllib.request.Request(url.replace(" ", "%20"), headers={"User-Agent": UA}), timeout=TIMEOUT_S).read()))
    db = sqlite3.connect(db_path)
    db.executescript(SCHEMA)
    for vid in changed:
        try:
            _ingest(db, fetch(f"{base_url}/{vid}.json"), eco)
        except (OSError, ValueError):
            continue
    db.commit()
    db.close()
    return len(changed)


# ── el cotejo ────────────────────────────────────────────────────────────────
def _affected_now(version: str, intro: str | None, fixed: str | None, last: str | None, kind: str) -> bool:
    from arx.modules import pkgver
    if intro and intro != "0" and pkgver.compare(kind, version, intro) < 0:
        return False
    if fixed:
        return pkgver.compare(kind, version, fixed) < 0
    if last:
        return pkgver.compare(kind, version, last) <= 0
    return True


def match(db_path: str, packages: list[tuple[str, str, str]], kind: str) -> list[dict]:
    """[(fuente, versión de la fuente, binario)] → lo vulnerable: un registro por (aviso, fuente)."""
    out, seen = [], set()
    db = sqlite3.connect(db_path)
    try:
        for src, ver, binary in packages:
            for vid, intro, fixed, last in db.execute(
                    "SELECT vid, introduced, fixed, last FROM affected WHERE pkg = ?", (src,)):
                if (vid, src) in seen or not _affected_now(ver, intro, fixed, last, kind):
                    continue
                seen.add((vid, src))
                row = db.execute("SELECT aliases, summary, severity FROM vuln WHERE id = ?", (vid,)).fetchone()
                aliases, summary, sev = (json.loads(row[0] or "[]"), row[1], row[2]) if row else ([], "", None)
                out.append({"id": vid, "cves": aliases, "pkg": src, "binary": binary, "installed": ver,
                            "fixed": fixed, "summary": summary, "cvss": sev})
    finally:
        db.close()
    return out


def to_compare(entries, kind: str, by: str = "source") -> list[tuple[str, str, str]]:
    """[(fuente, versión que se compara, binario)]. dpkg: la versión de la fuente, tal cual. rpm: el nombre del .src.rpm
    no lleva el epoch (lab C1, Rocky 9: openssl «3.5.9» contra un arreglo «1:3.0.1» salía vulnerable) y un subpaquete
    puede llevar su propia versión (perl-Foo 0.02 de perl 5.32): vale el binario cuya versión-release es la de su
    fuente, con su epoch; una fuente sin ninguno así, no se compara (mejor nada que un falso «vulnerable»)."""
    if by == "binary":   # el OVAL de Ubuntu nombra binarios, con la versión de cada binario
        return sorted({(p.name, p.version, p.name) for p in entries})
    if kind != "rpm":
        return sorted({(p.source, p.source_version, p.name) for p in entries})
    best: dict[str, tuple[str, str]] = {}
    for p in entries:
        vr = p.version.partition(":")[2] if ":" in p.version else p.version
        if vr != p.source_version:
            continue
        cur = best.get(p.source)
        if cur is None or p.name == p.source:
            best[p.source] = (p.version, p.name)
    return sorted((src, ver, name) for src, (ver, name) in best.items())


class NoAnswer(Exception):
    """El gestor de paquetes no contestó (no se pudo lanzar, no acabó a tiempo o salió con error): su salida vacía no
    es «nada»."""


def _query(argv: list[str]) -> str:
    """La salida de una consulta al gestor de paquetes (puede ir a la red: con el proxy del sistema). NoAnswer si no
    contestó: quien llama dice «no se pudo comprobar», nunca «nada pendiente»."""
    import subprocess
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=300, env=runcmd.query_env())
    except (OSError, subprocess.TimeoutExpired) as e:
        raise NoAnswer(type(e).__name__) from e
    if r.returncode != 0:
        raise NoAnswer((r.stderr or "").strip()[:200] or f"exit {r.returncode}")
    return r.stdout or ""


def candidates(kind: str, names: list[str], run=None) -> dict[str, str] | None:
    """{binario: la versión que instalaría el gestor de paquetes ahora} (una sola llamada). OSV publica el aviso antes
    de que llegue a los espejos (lab C1, Rocky 9: un kernel «arreglado en» una versión que dnf aún no tenía). None si
    el gestor no contestó."""

    from arx.modules import pkgver
    run = run or _query
    names = sorted({n for n in names if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_:-]{0,127}", n or "")})[:500]
    if not names:
        return {}
    out: dict[str, str] = {}
    try:
        if kind == "rpm":
            txt = run(["dnf", "-q", "repoquery", "--latest-limit=1", "--qf", "%{name} %{epoch}:%{version}-%{release}",
                       *names])
            for line in textlines((txt or "")):
                n, _, evr = line.strip().partition(" ")
                if n in names and evr:
                    if n not in out or pkgver.rpm_cmp(evr, out[n]) > 0:
                        out[n] = evr
        else:
            txt = run(["apt-cache", "policy", *names])
            cur = None
            for line in textlines((txt or "")):
                if line and not line.startswith(" ") and line.endswith(":"):
                    cur = line[:-1].strip()
                elif cur and line.strip().startswith("Candidate:"):
                    cand = line.split(":", 1)[1].strip()
                    if cand and cand != "(none)":
                        out[cur] = cand
    except (NoAnswer, OSError):
        return None
    except ValueError:
        return out
    return out


def pending_security(kind: str, run=None) -> list[dict] | None:
    """Lo que tu gestor de paquetes ya tiene esperando en el repositorio de SEGURIDAD de tu distribución, aunque el
    aviso aún no se haya publicado (lab C1, Ubuntu 24.04: libexpat1 en noble-security un día antes de su USN). None si
    el gestor no contestó (sin red, un proxy que no llega): eso no es «nada pendiente»."""
    run = run or _query
    out = []
    try:
        if kind == "rpm":
            for line in textlines((run(["dnf", "-q", "updateinfo", "list", "--security"]) or "")):
                f = line.split()
                if len(f) >= 3 and re.match(r"^[A-Z]+SA-\d", f[0]):
                    out.append({"advisory": f[0], "pkg": f[-1]})
        else:
            for line in textlines((run(["apt", "list", "--upgradable"]) or "")):
                m = re.match(r"^([^/\s]+)/(\S+) (\S+) \S+ \[upgradable from: ([^\]]+)\]", line)
                if m and "-security" in m.group(2):
                    out.append({"pkg": m.group(1), "to": m.group(3), "from": m.group(4)})
    except (NoAnswer, OSError):
        return None
    except ValueError:
        return out
    return out[:500]


def load_kev(path) -> dict[str, dict]:
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return {v["cveID"]: {"added": v.get("dateAdded"), "ransomware": v.get("knownRansomwareCampaignUse")}
            for v in data.get("vulnerabilities") or [] if isinstance(v, dict) and v.get("cveID")}


def load_epss(path, wanted: set[str]) -> dict[str, float]:
    out = {}
    try:
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            rows = csv.reader(line for line in f if not line.startswith("#"))
            for row in rows:
                if len(row) >= 2 and row[0] in wanted:
                    try:
                        out[row[0]] = float(row[1])
                    except ValueError:
                        continue
    except OSError:
        return {}
    return out


def score(v: dict) -> int:
    s = 45 * bool(v.get("kev")) + 20 * bool(v.get("exposed")) + 25 * float(v.get("epss") or 0) + \
        min(10.0, float(v.get("cvss") or 0))
    return int(round(s if v.get("fixed") else s / 2))


def exposed_sources(inventory=None) -> dict[str, list[str]]:
    """{paquete fuente: ["nginx:443", …]} de lo que escucha en la red (por el ejecutable que escucha)."""
    from arx.modules import exeid, pkgdb, recon
    out: dict[str, list[str]] = {}
    try:
        ports = recon.collect_ports() or []
    except Exception:  # noqa: BLE001
        return out
    inv = inventory or pkgdb.versions()
    for p in ports:
        if p.get("exposed") == "local":
            continue
        m = re.search(r"pid=(\d+)", str(p.get("process") or ""))
        try:
            exe = os.readlink(f"/proc/{m.group(1)}/exe").removesuffix(" (deleted)") if m else ""
        except OSError:
            exe = ""
        if not exe or exeid.of(int(m.group(1)), exe) in (exeid.IMAGE, exeid.OTHER):
            continue                       # el de un contenedor, por ejemplo: no es el paquete de este servidor
        try:
            binary = pkgdb.owner(exe)
        except Exception:  # noqa: BLE001
            binary = None
        pkg = inv.get(binary) if binary else None
        if pkg:
            label = f"{os.path.basename(exe)}:{str(p.get('local') or '').rsplit(':', 1)[-1]}"
            out.setdefault(pkg.source, [])
            if label not in out[pkg.source]:
                out[pkg.source].append(label)
    return out


@serialized("vulns")
def update(cfg: dict | None = None, now: float | None = None, force: bool = False) -> dict:
    """Descarga lo que cambió, rehace el índice si hace falta, coteja y deja el informe. {ok, why, n, …}"""
    now = time.time() if now is None else now
    eco = ecosystem()
    d = _dir()
    st = config.read_json(d / "state.json", {}) or {}
    if eco is None:
        rel = os_release()
        res = {"ok": False, "why": tr("OSV does not cover this system yet ({id} {v})", id=rel.get("ID", "?"),
                                      v=rel.get("VERSION_ID", "?"))}
        config.write_json(d / "report.json", {**res, "at": now})
        return res
    db_path = str(d / "osv.sqlite")
    try:
        if eco["source"] == "oval":
            bz = d / "oval.xml.bz2"
            if _fetch(eco["url"], bz, "oval", st, 64 << 20) or force or not os.path.exists(db_path) \
                    or st.get("eco") != eco["eco"]:
                build_oval(str(bz), db_path)
            st.update(eco=eco["eco"])
            _fetch_any(KEV_URLS, d / "kev.json", "kev", st)
            _fetch_any(EPSS_URLS, d / "epss.csv.gz", "epss", st)
        else:
            _update_osv(d, db_path, eco, st, force)
    except (OSError, ValueError, zipfile.BadZipFile, sqlite3.Error) as e:
        config.write_json(d / "state.json", st)
        return {"ok": False, "why": f"{type(e).__name__}: {str(e)[:200]}"}
    return _finish(d, db_path, eco, st, now)


def _update_osv(d, db_path: str, eco: dict, st: dict, force: bool) -> None:
    base, top = f"{OSV}/{eco['dir']}", f"{OSV}/{eco['top']}"
    csv_txt = None
    same = st.get("eco") == eco["eco"] and st.get("dir") == eco["dir"]   # otra fuente (antes, el zip por versión): de cero
    if os.path.exists(db_path) and same and st.get("since") and not force:
        csv_txt = _get_text(f"{top}/modified_id.csv")
        if apply_modified(db_path, csv_txt, st["since"], eco["eco"], top) is None:
            csv_txt = None
    if csv_txt is None:
        csv_txt = _get_text(f"{top}/modified_id.csv")   # antes del zip: lo que cambie mientras, en la próxima
        zpath = d / "osv.zip"
        _fetch(f"{base}/all.zip", zpath, "osv_zip", st)
        build_index(str(zpath), db_path, eco["eco"])
        try:
            treeops.remove(zpath, missing_ok=False)   # el índice basta; el zip son decenas de MB
        except OSError:
            pass
        st.pop("osv_zip", None)
    first = textlines(csv_txt)[0].partition(",")[0] if csv_txt.strip() else ""
    st.update(eco=eco["eco"], dir=eco["dir"], since=first or st.get("since"))
    _fetch_any(KEV_URLS, d / "kev.json", "kev", st)
    _fetch_any(EPSS_URLS, d / "epss.csv.gz", "epss", st)


def _finish(d, db_path: str, eco: dict, st: dict, now: float) -> dict:
    from arx.modules import pkgdb
    config.write_json(d / "state.json", st)
    inv = pkgdb.versions()
    pkgs = to_compare(inv.entries, eco["kind"], by=eco.get("by", "source"))
    found = match(db_path, pkgs, eco["kind"])
    kev = load_kev(d / "kev.json")
    epss = load_epss(d / "epss.csv.gz", {c for v in found for c in v["cves"]})
    exposed = exposed_sources(inv)
    from arx.modules import pkgver
    inv_by = {p.name: p for p in inv.entries}
    cand = candidates(eco["kind"], [v["binary"] for v in found if v["fixed"]])
    for v in found:
        c = (cand or {}).get(v["binary"])
        if v["fixed"] and c:
            # la del binario, comparada con el arreglo como fuente (dpkg: la candidata de la fuente es la del binario)
            v["installable"] = pkgver.compare(eco["kind"], c, v["fixed"]) >= 0 and \
                pkgver.compare(eco["kind"], c, inv_by[v["binary"]].version) > 0
            v["candidate"] = c
        else:
            v["installable"] = None if cand is None and v["fixed"] else False   # None: el gestor no contestó
        v["kev"] = next((c for c in v["cves"] if c in kev), None)
        v["epss"] = max((epss.get(c, 0.0) for c in v["cves"]), default=0.0)
        v["exposed"] = exposed.get(v["pkg"], [])
        v["score"] = score(v)
    found.sort(key=lambda v: (-v["score"], v["pkg"], v["id"]))
    for v in found:   # Ubuntu ESM: el arreglo solo con Ubuntu Pro
        v["pro"] = bool(v.get("fixed") and "esm" in str(v["fixed"]) and not v.get("installable"))
    st["last_run"] = now
    config.write_json(d / "state.json", st)
    waiting = pending_security(eco["kind"])
    report = {"ok": True, "at": now, "eco": eco["eco"], "pending_security": waiting, "kind": eco["kind"], "n": len(found),
              "manager_answered": cand is not None and waiting is not None,
              "kev": sum(1 for v in found if v["kev"]), "exposed": sum(1 for v in found if v["exposed"]),
              "fixable": sum(1 for v in found if v["fixed"]), "installable": sum(1 for v in found if v["installable"]),
              "items": found[:2000]}
    config.write_file(d / "report.json", json.dumps(report))
    return {"ok": True, "n": len(found), "kev": report["kev"], "exposed": report["exposed"]}


def report() -> dict:
    return config.read_json(_dir() / "report.json", {}) or {}


# ── en el guardián ───────────────────────────────────────────────────────────
_seen_report = [None]
_seen_file: list = [None]


def findings(rep: dict | None = None) -> list[dict]:
    """Del informe, lo que merece un aviso: un KEV expuesto (crítico), un KEV o un EPSS alto expuesto (alto). Una vez
    por informe nuevo; el fp hace el resto (un mismo aviso no se repite)."""
    seen = None
    if rep is None:
        try:
            seen = statsig.sig(os.stat(_dir() / "report.json"))
        except OSError:
            pass
        if seen is not None and _seen_report[0] is not None and seen == _seen_file[0]:
            return []   # el mismo fichero que ya se miró: no se vuelve a leer
        rep = report()
    if not rep.get("ok") or rep.get("at") == _seen_report[0]:
        _seen_file[0] = seen
        return []
    _seen_report[0] = rep.get("at")
    out = []
    for v in rep.get("items") or []:
        kev, exp, epss = v.get("kev"), v.get("exposed") or [], float(v.get("epss") or 0)
        if kev and exp:
            sev = "crit"
        elif kev or (exp and epss >= 0.5):
            sev = "high"
        else:
            continue
        what = tr("{cve} in {pkg} {ver}", cve=kev or (v.get("cves") or [v["id"]])[0], pkg=v["pkg"], ver=v["installed"])
        detail = what + (tr(" · exploited in the wild (CISA KEV)") if kev else "") + \
            (tr(" · exposed: {svc}", svc=", ".join(exp[:3])) if exp else "") + \
            (tr(" · EPSS {p} %", p=round(100 * epss)) if epss else "") + \
            (tr(" · fixed in {f}, installable now", f=v["fixed"]) if v.get("installable") else
             tr(" · fixed in {f}, not yet in your repositories", f=v["fixed"]) if v.get("fixed") else
             tr(" · no fix published yet"))
        out.append({"sev": sev, "kind": "vuln_fixable" if v.get("installable") else "vuln_known", "detail": detail,
                    "why": tr("a vulnerability that is being exploited, on something that listens on the network, is "
                              "how servers get taken") if kev else
                    tr("a likely-to-be-exploited vulnerability on something that listens on the network"),
                    "target": {"pkg": v["pkg"], "binary": v.get("binary"), "installed": v["installed"],
                               "fixed": v.get("fixed"), "installable": bool(v.get("installable")), "id": v["id"],
                               "cves": v.get("cves") or [], "kev": kev, "exposed": exp},
                    "fp_key": f"vuln_known|{v['pkg']}|{v['id']}"})
    return out


def due(now: float | None = None) -> bool:
    st = config.read_json(_dir() / "state.json", {}) or {}
    return (time.time() if now is None else now) - float(st.get("last_run") or 0) >= EVERY_S



# ── actualizar el paquete (nivel 2, con tu palabra) ──────────────────────────
def _binaries_of(source: str) -> list[str]:
    from arx.modules import pkgdb
    return sorted({p.name for p in pkgdb.versions().entries if p.source == source})


def _listening(exposed: list[str]) -> bool:
    """¿Siguen escuchando los puertos que este paquete servía?"""
    from arx.modules import recon
    want = {e.rsplit(":", 1)[-1] for e in exposed}
    if not want:
        return True
    try:
        ports = {str(p.get("local") or "").rsplit(":", 1)[-1] for p in recon.collect_ports() or []}
    except Exception:  # noqa: BLE001
        return False
    return want <= ports


def upgrade(target: dict, run=None, wait_s: float = 30.0, guard=None) -> tuple[str, dict | None]:
    """Del repositorio de tu distribución, solo si la versión que arregla ya está ahí. Antes, la versión de ahora;
    después, que lo que escuchaba siga escuchando; si no, vuelta atrás (rpm: `dnf history undo`; dpkg: la versión de
    antes si sigue en la caché o en el repositorio). Nunca el kernel ni un reinicio.

    `guard(plan)` (0.1.2 · estado, revisión b): un contexto de write-ahead (response._write_ahead) que anota la vuelta
    atrás ANTES de tocar el gestor de paquetes; si Arx muere a mitad, reconcile_intents la encuentra y compara
    versiones (upgrade_applied). Con la actualización hecha y comprobada, el contexto la registra."""
    import contextlib
    import subprocess

    from arx.modules import pkgdb
    # como lo lanzaría la distribución (idioma, PATH de servicio, proxy); needrestart reinicia lo que use lo arreglado
    run = run or (lambda argv: runcmd.run(argv, capture_output=True, text=True, timeout=1800,
                                               env=runcmd.admin_env(NEEDRESTART_MODE="a"), via="maintenance"))
    src, binary = str(target.get("pkg") or ""), str(target.get("binary") or "")
    if not target.get("installable") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}", src):
        return tr("no installable fix in your repositories yet: nothing to do"), None
    if src in ("linux", "kernel") or binary.startswith(("linux-image", "kernel")):
        return tr("a kernel update needs a reboot: Arx never does that on its own; run your distribution's update "
                  "and reboot when it suits you"), None
    names = _binaries_of(src) or [binary]
    before = {n: (pkgdb.lookup(n).version if pkgdb.lookup(n) else None) for n in names}
    kind = (ecosystem() or {}).get("kind")
    argv = ["dnf", "-y", "-q", "upgrade", *names] if kind == "rpm" else \
        ["apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade", *names]
    plan = {"tool": "pkg_rollback", "kind": kind, "versions": before}
    with (guard(plan) if guard else contextlib.nullcontext()) as w:
        if w is not None and not w.ok:
            return w.refusal, None
        try:
            r = run(argv)
        except (OSError, subprocess.TimeoutExpired) as e:
            return tr("the update could not run ({e})", e=type(e).__name__), None
        if getattr(r, "returncode", 1) != 0:
            return tr("the package manager refused the update ({e}): nothing changed",
                      e=(getattr(r, "stderr", "") or "").strip()[:120]), None
        pkgdb.clear()
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline and not _listening(target.get("exposed") or []):
            time.sleep(2)
        if _listening(target.get("exposed") or []):
            after = {n: (pkgdb.lookup(n).version if pkgdb.lookup(n) else None) for n in names}
            if w is not None:
                w.commit(plan)
            return tr("{src} updated ({a} → {b}); what it served still answers", src=src,
                      a=before.get(binary) or "?", b=after.get(binary) or "?"), plan
        back = rollback({"kind": kind, "versions": before}, run)
    return tr("{src} updated but {svc} stopped answering: {back}", src=src,
              svc=", ".join(target.get("exposed") or []), back=back), None


def upgrade_applied(revert: dict) -> bool | None:
    """¿Llegó a hacerse la actualización que anunciaba esta vuelta atrás? True si algún paquete ya no está en la
    versión de antes; False si todos siguen igual; None si no se sabe (sin base de paquetes, o con dpkg a medias:
    `dpkg --audit` no vacío, que hay que mirar)."""
    import subprocess

    from arx.modules import pkgdb
    vers = {n: v for n, v in (revert.get("versions") or {}).items() if isinstance(n, str) and v}
    if not vers:
        return None
    if revert.get("kind") != "rpm":
        try:
            r = runcmd.run(["dpkg", "--audit"], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired):
            return None   # sin respuesta de dpkg no se sabe (una salida vacía no es «nada a medias»)
        if r.returncode != 0 or (r.stdout or "").strip():
            return None
    try:
        pkgdb.clear()
        now = {n: (pkgdb.lookup(n).version if pkgdb.lookup(n) else None) for n in vers}
    except Exception:  # noqa: BLE001
        return None
    if any(v is None for v in now.values()):
        return None
    return any(now[n] != v for n, v in vers.items())


def rollback(revert: dict, run=None) -> str:
    run = run or (lambda argv: runcmd.run(argv, capture_output=True, text=True, timeout=1800,
                                               env=runcmd.admin_env(), via="maintenance"))
    vers = {n: v for n, v in (revert.get("versions") or {}).items()
            if v and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}", n) and re.fullmatch(r"[0-9A-Za-z.+~:_-]+", v)}
    if not vers:
        return tr("no previous version to go back to")
    if revert.get("kind") == "rpm":
        r = run(["dnf", "-y", "-q", "history", "undo", "last"])
    else:
        r = run(["apt-get", "-y", "-q", "--allow-downgrades", "install", *[f"{n}={v}" for n, v in vers.items()]])
    return tr("back to the previous version") if getattr(r, "returncode", 1) == 0 else \
        tr("could not go back ({e})", e=(getattr(r, "stderr", "") or "").strip()[:120])


def _review_cli(cfg: dict, new: bool = False, tick_s: float = 30.0) -> int:
    import threading
    from arx.modules import review
    if not report():
        print(tr("Checking known vulnerabilities first (public lists; nothing about this server is sent)…"))
        update(cfg)
    now = review.current()
    prev = review.last()
    if not new and prev.get("ok") and prev.get("facts_sha") == review.facts_sha(now[0]):
        # lo mismo que la última vez: la misma respuesta, sin volver a gastar
        print(tr("Nothing changed since the last review ({when} UTC); this is it. To ask again:  arx vulns review --new",
                 when=time.strftime("%Y-%m-%d %H:%M", time.gmtime(prev.get("at") or 0))))
        return _print_review(prev)
    from arx.modules import destkeys
    if not destkeys.account_for("operate", "vulns review", destkeys.ai_entries(cfg)):
        return 1
    print(tr("Asking your model for a security review of this server (a summary of verified facts, {anon})…",
             anon=tr("anonymized") if (cfg.get("ai") or {}).get("anonymize") else tr("not anonymized; to anonymize: ai.anonymize")))
    box: dict = {}
    t = threading.Thread(target=lambda: box.update(res=review.run(cfg, now=now)), daemon=True)
    t.start()
    began = time.monotonic()
    while t.is_alive():   # un modelo que razona tarda minutos: se ve que sigue, y la sesión SSH no se queda callada
        t.join(tick_s)
        if t.is_alive():
            print(tr("  … the model is still thinking ({s} s)", s=int(time.monotonic() - began)), flush=True)
    return _print_review(box.get("res") or {"ok": False, "why": "?"})


def _print_review(res: dict) -> int:
    from arx.redact import printable
    if not res.get("ok"):
        print(tr("⚠ {why}", why=printable(res.get("why") or "?")))
        return 1
    print(tr("\n▸ Security review · {model}", model=printable(res.get("model") or "?")))
    print("  " + printable(res.get("summary") or "").replace("\n", "\n  "))
    for i, r in enumerate(res.get("risks") or [], 1):
        print(f"\n  {i}. {printable(r['title'])}")
        print("     " + printable(r["why"]).replace("\n", "\n     "))
        for p in r["proposals"]:
            print(tr("     → {title}:  arx vulns apply {id}", title=printable(res["catalog"][p]["title"]), id=p))
    # lo aplicable que el modelo no citó también se enseña: el catálogo lo calcula Arx, no el modelo
    cited = {p for r in res.get("risks") or [] for p in r["proposals"]}
    rest = [(cid, c) for cid, c in (res.get("catalog") or {}).items() if cid not in cited]
    if rest:
        print(tr("\n  Also applicable here (Arx's own checks):"))
        for cid, c in rest:
            print(tr("     → {title}:  arx vulns apply {id}", title=printable(c["title"]), id=cid))
    print(tr("\nNothing was changed. Each proposal is tested, applied and checked, and undone if it fails; it asks for "
             "your word."))
    return 0


# ── arx vulns ────────────────────────────────────────────────────────────────
def register(sub) -> None:
    p = sub.add_parser("vulns", help=tr("known vulnerabilities in what is installed here: exploited, exposed, fixed"))
    s = p.add_subparsers(dest="vulns_cmd")
    s.add_parser("list", help=tr("the report (the default)"))
    s.add_parser("on", help=tr("check every day (downloads public lists; sends nothing about this server)"))
    s.add_parser("off", help=tr("stop checking (asks for your word)"))
    s.add_parser("update", help=tr("check now"))
    pr = s.add_parser("review", help=tr("a security review of this server with your AI model"))
    pr.add_argument("--new", action="store_true", help=tr("ask the model again even if nothing changed"))
    pa = s.add_parser("apply", help=tr("apply a proposal of the review (asks for your word)"))
    pa.add_argument("id")
    pu = s.add_parser("undo", help=tr("undo a proposal Arx applied (asks for your word)"))
    pu.add_argument("id")


def run_cli(args) -> int:
    from arx.redact import printable
    cfg = config.load_config_disk()
    cmd = getattr(args, "vulns_cmd", None) or "list"
    if cmd in ("on", "update"):
        if cmd == "on":
            cfg.setdefault("vulns", {})["enabled"] = True
            config.save_config(cfg)
            print(tr("Downloading the public lists (OSV for your distribution, CISA KEV, EPSS); nothing about this "
                     "server is sent…"))
        res = update(cfg)
        if not res.get("ok"):
            print(tr("⚠ {why}", why=printable(res.get("why") or "?")))
            return 1
        cmd = "list"
    if cmd == "review":
        return _review_cli(cfg, new=bool(getattr(args, "new", False)))
    if cmd in ("apply", "undo"):
        from arx.modules import review
        from arx import accounts
        if accounts.authorize("configure", f"vulns {cmd}") is None:
            return 1
        ok, msg = (review.apply if cmd == "apply" else review.undo)(str(args.id))
        print(("✓ " if ok else "⚠ ") + printable(msg))
        return 0 if ok else 1
    if cmd == "off":
        from arx import accounts
        if accounts.authorize("configure", f"vulns {cmd}") is None:
            return 1
        cfg.setdefault("vulns", {})["enabled"] = False
        config.save_config(cfg)
        print(tr("✓ Vulnerability checks off."))
        return 0
    rep = report()
    if not rep:
        print(tr("No check yet. To check every day:  arx vulns on") if not settings(cfg)["enabled"] else
              tr("The first check has not finished yet; or run it now:  arx vulns update"))
        return 0
    if not rep.get("ok"):
        print(tr("⚠ {why}", why=printable(rep.get("why") or "?")))
        return 1
    when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(rep.get("at") or 0))
    print(tr("▸ Arx: known vulnerabilities · {eco} · {when} UTC", eco=rep.get("eco"), when=when))
    print(tr("  {n} in installed packages · exploited in the wild (KEV): {k} · on something listening: {e} · with a "
             "fix installable now: {i}", n=rep.get("n", 0), k=rep.get("kev", 0), e=rep.get("exposed", 0),
             i=rep.get("installable", 0)))
    for v in (rep.get("items") or [])[:20]:
        flags = "".join([" KEV" if v.get("kev") else "", " ⇄" + ",".join(v["exposed"][:2]) if v.get("exposed") else "",
                         f" EPSS {round(100 * float(v.get('epss') or 0))}%" if v.get("epss") else ""])
        fix = tr("→ {f} (installable)", f=v["fixed"]) if v.get("installable") else \
            tr("→ {f} (your package manager did not answer)", f=v["fixed"]) if v.get("fixed") and \
            v.get("installable") is None and "installable" in v else \
            tr("→ {f} (only with Ubuntu Pro)", f=v["fixed"]) if v.get("pro") else \
            tr("→ {f} (not yet in your repositories)", f=v["fixed"]) if v.get("fixed") else tr("no fix yet")
        print(f"  {v['score']:>3}  {printable(v['pkg'])} {printable(v['installed'])} {fix}  "
              f"{printable((v.get('cves') or [v['id']])[0])}{flags}")
    if rep.get("pending_security", []) is None or rep.get("manager_answered") is False:
        print(tr("\nYour package manager did not answer (no network, or a proxy it cannot reach): what is waiting in "
                 "your distribution's repository could not be checked. It is checked again on the next update "
                 "(arx vulns update)."))
    waiting = rep.get("pending_security") or []
    if waiting:
        names = ", ".join(sorted({w["pkg"] for w in waiting})[:8])
        print(tr("\n{n} security update(s) already waiting in your distribution's repository ({names}): apply them "
                 "with your usual update (apt upgrade / dnf upgrade --security), or turn on automatic security "
                 "updates (unattended-upgrades / dnf-automatic).", n=len(waiting), names=names))
    if rep.get("installable"):
        print(tr("\nWhat has a fix: your distribution's update (apt upgrade / dnf upgrade); Arx offers it as an action "
                 "when it is exploited and exposed."))
    return 0
