#!/usr/bin/env python3
"""Rehace src/arx/modules/kdoors_data.py: en qué versión del núcleo arregló cada distribución los de kdoors.DOORS.

    python3 tools/kdoors/refresh.py            # lo escribe
    python3 tools/kdoors/refresh.py --check    # dice si ha cambiado, sin escribir

Fuentes, las de cada distribución (con sus parches retroportados, nunca la versión del proyecto original):
  · Debian: security-tracker.debian.org (la tabla «fixed versions» de cada CVE; una por rama del núcleo)
  · Ubuntu: ubuntu.com/security/cves/<CVE>.json (una por núcleo base y variante)
  · RHEL y Rocky: access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json (una por versión menor)
  · AlmaLinux: api.osv.dev (sus avisos, que a veces salen antes y con número propio)

Además de las versiones (FIXED), las ramas a las que su distribución dice que no afecta (UNAFFECTED). De una rama que no
está en ninguna de las dos (retirada, o que aún no ha mirado), kdoors solo dice algo si sus dos vecinas tuvieron arreglo.
"""
from __future__ import annotations

import html
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
OUT = ROOT / "src/arx/modules/kdoors_data.py"
UBUNTU_FLAVOURS = {"linux": "generic", "linux-aws": "aws", "linux-azure": "azure", "linux-gcp": "gcp",
                   "linux-oracle": "oracle", "linux-raspi": "raspi", "linux-ibm": "ibm", "linux-gke": "gke",
                   "linux-kvm": "kvm", "linux-lowlatency": "lowlatency"}
# el núcleo con el que salió cada versión: un estado sin versión de paquete se dice de él
UBUNTU_BASE = {"trusty": "3.13.0", "xenial": "4.4.0", "bionic": "4.15.0", "focal": "5.4.0", "jammy": "5.15.0",
               "noble": "6.8.0", "plucky": "6.14.0", "questing": "6.17.0", "resolute": "7.0.0"}
DEBIAN_BASE = {"buster": "4.19", "bullseye": "5.10", "bookworm": "6.1", "trixie": "6.12"}


def get(url: str, data: bytes | None = None) -> bytes:
    head = {"User-Agent": "Mozilla/5.0 (kdoors refresh)", "Content-Type": "application/json"}
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=head), timeout=90) as r:
        return r.read()


def numbers(text: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", text)]


def by_branch(rows: dict) -> dict:
    return dict(sorted(rows.items(), key=lambda kv: numbers(kv[0])))


def debian(page: str) -> tuple[dict, dict]:
    """(arregladas, no afectadas) de la página de un CVE en el seguimiento de Debian."""
    page = html.unescape(re.sub(r"<[^>]*>", " ", page))
    out, no = {}, {}
    for ver in re.findall(r"\blinux(?:-[\d.]+)?\s+source\s+(?:\S+\s+)??\(?[a-z]+\)?\s+(\d\S+)", page):
        branch = ".".join(ver.split(".")[:2]).split("-")[0]
        ver = ver.split("~")[0]
        if branch not in out or numbers(ver) < numbers(out[branch]):
            out[branch] = ver
    for own, release in re.findall(r"\blinux(?:-([\d.]+))?\s+source\s+\(?([a-z]+)\)?\s+\(?not\s+affected\)?", page):
        branch = own or DEBIAN_BASE.get(release)
        if branch and branch not in out:
            no[branch] = []
    return by_branch(out), by_branch(no)


def _ubuntu_base(package: str, release: str, version: str) -> str | None:
    """El núcleo base al que no afecta: el del nombre del paquete (linux-hwe-6.14); si no, el de esa
    versión de Ubuntu, o el del paquete que nombra si es posterior (nombra el primero que hubo, a veces de antes)."""
    m = re.search(r"-(\d+\.\d+)$", package)
    if m:
        return m.group(1) + ".0"
    m = re.match(r"(\d+\.\d+\.\d+)-\d", version)
    return max((b for b in (UBUNTU_BASE.get(release), m and m.group(1)) if b), key=numbers, default=None)


def ubuntu(doc: dict) -> tuple[dict, dict]:
    """(arregladas, no afectadas) del JSON de un CVE de Ubuntu."""
    out: dict = {}
    no: dict = {}
    for p in doc["packages"]:
        name = re.sub(r"^linux-hwe-[\d.]+$", "linux", p["name"])
        flavour = UBUNTU_FLAVOURS.get(re.sub(r"(?<=[a-z])-\d+\.\d+$", "", name))
        for s in p["statuses"] if flavour else ():
            status, text = s.get("status"), s.get("description") or ""
            m = re.fullmatch(r"(\d+\.\d+\.\d+)-(\d+\.\d+)(?:~\S+)?", text)
            if status == "released" and m:
                got = out.setdefault(m.group(1), {})
                if flavour not in got or numbers(m.group(2)) < numbers(got[flavour]):
                    got[flavour] = m.group(2)
            elif status == "not-affected" and s.get("release_codename") != "upstream":
                base = _ubuntu_base(p["name"], s.get("release_codename") or "", text)
                if base:
                    no.setdefault(base, set()).add(flavour)
    no = {b: sorted(f - set(out.get(b, ()))) for b, f in no.items()}
    return ({b: dict(sorted(v.items())) for b, v in by_branch(out).items()},
            by_branch({b: f for b, f in no.items() if f}))


def _el(rows) -> dict:
    out: dict = {}
    for ver in rows:
        m = re.search(r"(\d+\.\d+\.\d+-[\d.]+)\.el(\d+)_(\d+)", ver)
        if not m:
            continue
        major, minor = out.setdefault(m.group(2), {}), m.group(3)
        if minor not in major or numbers(m.group(1)) < numbers(major[minor]):
            major[minor] = m.group(1)
    return {k: dict(sorted(out[k].items(), key=lambda kv: int(kv[0]))) for k in sorted(out, key=int)}


def redhat(doc: dict) -> tuple[dict, dict]:
    """(arregladas, no afectadas) del JSON de un CVE de Red Hat."""
    fixed = _el(r["package"] for r in doc.get("affected_release") or []
                if re.match(r"kernel-(0:)?\d", r.get("package") or "") and "NVIDIA" not in r.get("product_name", ""))
    no = {}
    for r in doc.get("package_state") or []:
        m = re.fullmatch(r"Red Hat Enterprise Linux (\d+)", r.get("product_name") or "")
        if m and r.get("package_name") == "kernel" and r.get("fix_state") == "Not affected":
            no[m.group(1)] = []
    return fixed, by_branch(no)


def alma(cves) -> dict:
    rows: dict = {c: [] for c in cves}
    for major in ("8", "9", "10"):
        token = None
        while True:
            body = {"package": {"name": "kernel", "ecosystem": f"AlmaLinux:{major}"},
                    **({"page_token": token} if token else {})}
            doc = json.loads(get("https://api.osv.dev/v1/query", json.dumps(body).encode()))
            for v in doc.get("vulns") or []:
                names = set((v.get("aliases") or []) + (v.get("related") or []) + (v.get("upstream") or []))
                fixed = [ev["fixed"] for a in v["affected"] if a["package"]["name"] == "kernel"
                         for r in a.get("ranges") or [] for ev in r["events"] if "fixed" in ev]
                for c in names & set(cves):
                    rows[c] += fixed
            token = doc.get("next_page_token")
            if not token:
                break
    return {c: _el(r) for c, r in rows.items()}


def table(cves) -> tuple[dict, dict]:
    """(FIXED, UNAFFECTED): {CVE: {distribución: {rama: …}}}."""
    al = alma(cves)
    out: tuple[dict, dict] = ({}, {})
    for c in cves:
        rows = {"debian": debian(get(f"https://security-tracker.debian.org/tracker/{c}").decode("utf-8", "replace")),
                "ubuntu": ubuntu(json.loads(get(f"https://ubuntu.com/security/cves/{c}.json"))),
                "el": redhat(json.loads(get(f"https://access.redhat.com/hydra/rest/securitydata/cve/{c}.json"))),
                "almalinux": (al[c], {})}
        for i, part in enumerate(out):
            got = {dist: r[i] for dist, r in rows.items() if r[i]}
            if got or i == 0:
                part[c] = got
    return out


def render_branches(name: str, data: dict) -> list[str]:
    """{CVE: {distribución: {rama: [variantes]}}}, una línea por distribución (o las que hagan falta)."""
    lines = [f"{name}: dict[str, dict] = {{"]
    for cve, by in data.items():
        lines.append(f'    "{cve}": {{')
        for dist, rows in by.items():
            cur = f'        "{dist}": {{'
            for branch, flavours in rows.items():
                item = f'"{branch}": ({"".join(chr(34) + f + chr(34) + ", " for f in flavours).rstrip()}), '
                if len(cur) + len(item) > 118:
                    lines.append(cur.rstrip())
                    cur = " " * 12
                cur += item
            lines.append(cur.rstrip(", ") + "},")
        lines.append("    },")
    return [*lines, "}"]


def render(tables: tuple[dict, dict], day: str) -> str:
    lines = ['"""Arx · kdoors_data: en qué versión arregló cada distribución los fallos del núcleo que mira kdoors.',
             "",
             "Lo escribe tools/kdoors/refresh.py con lo que publica cada distribución (sus parches retroportados); no "
             "se edita a", "mano. Debian, por rama del núcleo; Ubuntu, por núcleo base y variante; RHEL y Rocky («el») y "
             "AlmaLinux, por versión",
             "menor. UNAFFECTED: las ramas a las que su distribución dice que no afecta. Lo que no está aquí no se "
             'afirma.\n"""', f'DATE = "{day}"', "FIXED: dict[str, dict] = {"]
    for cve, by in tables[0].items():
        lines.append(f'    "{cve}": {{')
        for dist, rows in by.items():
            lines.append(f'        "{dist}": {{')
            for key, val in rows.items():
                if isinstance(val, str):
                    lines.append(f'            "{key}": "{val}",')
                    continue
                cur = f'            "{key}": {{'
                for k, v in val.items():
                    item = f'"{k}": "{v}", '
                    if len(cur) + len(item) > 116:
                        lines.append(cur.rstrip())
                        cur = " " * 16
                    cur += item
                lines.append(cur.rstrip(", ") + "},")
            lines.append("        },")
        lines.append("    },")
    return "\n".join([*lines, "}", *render_branches("UNAFFECTED", tables[1]), ""])


def main() -> int:
    from arx.modules import kdoors
    cves = sorted({c for d in kdoors.DOORS.values() for c in d.cves})
    tables = table(cves)
    data = tables[0]
    empty = [c for c in cves if "debian" not in data[c] or "ubuntu" not in data[c]]
    if empty:
        print("sin datos de Debian o Ubuntu (¿cambió la página?):", ", ".join(empty))
        return 1
    if "--check" in sys.argv:
        same = render(tables, "") == re.sub(r'(?m)^DATE = ".*"$', 'DATE = ""', OUT.read_text(encoding="utf-8"))
        print("igual" if same else "ha cambiado: python3 tools/kdoors/refresh.py")
        return 0
    OUT.write_text(render(tables, time.strftime("%Y-%m-%d", time.gmtime())), encoding="utf-8")
    print(f"{OUT.relative_to(ROOT)}: {len(data)} fallos")
    return 0


if __name__ == "__main__":
    sys.exit(main())
