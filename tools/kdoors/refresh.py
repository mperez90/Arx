#!/usr/bin/env python3
"""Rehace src/arx/modules/kdoors_data.py: en qué versión del núcleo arregló cada distribución los de kdoors.DOORS.

    python3 tools/kdoors/refresh.py            # lo escribe
    python3 tools/kdoors/refresh.py --check    # dice si ha cambiado, sin escribir

Fuentes, las de cada distribución (con sus parches retroportados, nunca la versión del proyecto original):
  · Debian: security-tracker.debian.org (la tabla «fixed versions» de cada CVE; una por rama del núcleo)
  · Ubuntu: ubuntu.com/security/cves/<CVE>.json (una por núcleo base y variante)
  · RHEL y Rocky: access.redhat.com/hydra/rest/securitydata/cve/<CVE>.json (una por versión menor)
  · AlmaLinux: api.osv.dev (sus avisos, que a veces salen antes y con número propio)
"""
from __future__ import annotations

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


def get(url: str, data: bytes | None = None) -> bytes:
    head = {"User-Agent": "Mozilla/5.0 (kdoors refresh)", "Content-Type": "application/json"}
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=head), timeout=90) as r:
        return r.read()


def numbers(text: str) -> list[int]:
    return [int(x) for x in re.findall(r"\d+", text)]


def debian(cve: str) -> dict:
    page = re.sub(r"<[^>]*>", " ", get(f"https://security-tracker.debian.org/tracker/{cve}").decode("utf-8", "replace"))
    out = {}
    for ver in re.findall(r"\blinux(?:-[\d.]+)?\s+source\s+(?:\S+\s+)??\(?[a-z]+\)?\s+(\d\S+)", page):
        branch = ".".join(ver.split(".")[:2]).split("-")[0]
        ver = ver.split("~")[0]
        if branch not in out or numbers(ver) < numbers(out[branch]):
            out[branch] = ver
    return dict(sorted(out.items(), key=lambda kv: numbers(kv[0])))


def ubuntu(cve: str) -> dict:
    out: dict = {}
    for p in json.loads(get(f"https://ubuntu.com/security/cves/{cve}.json"))["packages"]:
        name = re.sub(r"^linux-hwe-[\d.]+$", "linux", p["name"])
        flavour = UBUNTU_FLAVOURS.get(re.sub(r"(?<=[a-z])-\d+\.\d+$", "", name))
        for s in p["statuses"] if flavour else ():
            m = re.fullmatch(r"(\d+\.\d+\.\d+)-(\d+\.\d+)(?:~\S+)?", s.get("description") or "")
            if s.get("status") != "released" or not m:
                continue
            got = out.setdefault(m.group(1), {})
            if flavour not in got or numbers(m.group(2)) < numbers(got[flavour]):
                got[flavour] = m.group(2)
    return {k: dict(sorted(v.items())) for k, v in sorted(out.items(), key=lambda kv: numbers(kv[0]))}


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


def redhat(cve: str) -> dict:
    doc = json.loads(get(f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve}.json"))
    return _el(r["package"] for r in doc.get("affected_release") or []
               if re.match(r"kernel-(0:)?\d", r.get("package") or "") and "NVIDIA" not in r.get("product_name", ""))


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


def table(cves) -> dict:
    al = alma(cves)
    out = {}
    for c in cves:
        row = {"debian": debian(c), "ubuntu": ubuntu(c), "el": redhat(c), "almalinux": al[c]}
        out[c] = {k: v for k, v in row.items() if v}
    return out


def render(data: dict, day: str) -> str:
    lines = ['"""Arx · kdoors_data: en qué versión arregló cada distribución los fallos del núcleo que mira kdoors.',
             "",
             "Lo escribe tools/kdoors/refresh.py con lo que publica cada distribución (sus parches retroportados); no "
             "se edita a", "mano. Debian, por rama del núcleo; Ubuntu, por núcleo base y variante; RHEL y Rocky («el») y "
             "AlmaLinux, por versión",
             'menor. Lo que no está aquí no se afirma.\n"""', f'DATE = "{day}"', "FIXED: dict[str, dict] = {"]
    for cve, by in data.items():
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
    return "\n".join([*lines, "}", ""])


def main() -> int:
    from arx.modules import kdoors
    cves = sorted({c for d in kdoors.DOORS.values() for c in d.cves})
    data = table(cves)
    empty = [c for c in cves if "debian" not in data[c] or "ubuntu" not in data[c]]
    if empty:
        print("sin datos de Debian o Ubuntu (¿cambió la página?):", ", ".join(empty))
        return 1
    if "--check" in sys.argv:
        from arx.modules import kdoors_data
        print("igual" if data == kdoors_data.FIXED else "ha cambiado: python3 tools/kdoors/refresh.py")
        return 0
    OUT.write_text(render(data, time.strftime("%Y-%m-%d", time.gmtime())), encoding="utf-8")
    print(f"{OUT.relative_to(ROOT)}: {len(data)} fallos")
    return 0


if __name__ == "__main__":
    sys.exit(main())
