#!/usr/bin/env python3
"""Las reglas de Arx en un manager de Wazuh de verdad (CI, job wazuh): cada evento de muestra, por wazuh-logtest, debe
salir con la regla, el nivel y la técnica de ATT&CK que le tocan.
  python3 lab/wazuh/check.py <contenedor>"""
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
os.environ.setdefault("ARX_STATE_DIR", "/tmp/arx-wazuh-state")
os.environ.setdefault("ARX_CONFIG_DIR", "/tmp/arx-wazuh-config")

from arx.export import schema, wazuh  # noqa: E402

CASES = [  # (incidente del registro, nivel esperado, técnicas esperadas, regla de tipo o de gravedad)
    ({"kind": "incident", "finding_kind": "auth_bruteforce", "sev": "high", "fp": "a1",
      "detail": "30 failed logins to SSH from 185.220.101.5", "target": {"ip": "185.220.101.5"}}, 10, ["T1110"], "kind"),
    ({"kind": "incident", "finding_kind": "ransomware", "sev": "crit", "fp": "b2",
      "detail": "mass encryption of data: /tmp/x (pid 9)", "target": {"exe": "/tmp/x"}}, 12, ["T1486"], "kind"),
    ({"kind": "incident", "finding_kind": "reverse_shell", "sev": "crit", "fp": "c3",
      "detail": "shell -> 203.0.113.5:4444 | evil=\"x\" <b>", "target": {"ip": "203.0.113.5"}}, 12, ["T1059.004"], "kind"),
    # ATT&CK v19+: los de Defense Impairment (antes T1562.x). Las reglas llevan el vigente y el antiguo: el aviso tiene
    # que salir con uno de los dos, según lo que conozca la base de ATT&CK del manager
    ({"kind": "incident", "finding_kind": "firewall_reset", "sev": "high", "fp": "e5",
      "detail": "the firewall was flushed", "target": {}}, 10, [("T1686", "T1562.004")], "kind"),
    ({"kind": "incident", "finding_kind": "listen_ports", "sev": "med", "fp": "d4",
      "detail": "new in listen_ports: tcp 8099", "target": {"port": 8099}}, 7, [], "sev"),
    ({"kind": "block_lifted", "detail": "203.0.113.5", "by": "operator"}, 3, [], "sev"),
]


def logtest(container: str, line: str) -> str:
    r = subprocess.run(["docker", "exec", "-i", container, "/var/ossec/bin/wazuh-logtest"], input=line + "\n",
                       capture_output=True, text=True, timeout=60)
    return r.stdout + r.stderr


def main() -> int:
    container = sys.argv[1] if len(sys.argv) > 1 else "wazuh"
    kind_ids = {k: wazuh.KIND_BASE + i * len(wazuh.SEV) for i, k in enumerate(wazuh.kinds())}
    sev_idx = {s: i for i, (s, _l) in enumerate(wazuh.SEV)}
    bad = 0
    for inc, level, techs, by in CASES:
        ev = schema.event_of(inc)
        out = logtest(container, json.dumps(ev, ensure_ascii=True))
        rid = re.search(r"id: '(\d+)'", out)
        lvl = re.search(r"level: '(\d+)'", out)
        mitre = re.findall(r"T\d{4}(?:\.\d{3})?", out.split("Phase 3", 1)[-1])
        want_id = (kind_ids[ev["kind"]] + sev_idx[ev["sev"]]) if by == "kind" else wazuh.BASE_ID + 1 + sev_idx[ev["sev"]]
        ok = rid and int(rid.group(1)) == want_id and lvl and int(lvl.group(1)) == level and \
            all(any(x in mitre for x in (t if isinstance(t, tuple) else (t,))) for t in techs)
        print(f"{'✓' if ok else '✗'} {ev['kind']:<16} {ev['sev']:<5} rule {rid.group(1) if rid else '?'} "
              f"(want {want_id}) level {lvl.group(1) if lvl else '?'} (want {level}) mitre {sorted(set(mitre))}")
        if not ok:
            bad += 1
            print(out[-1500:])
    print(f"wazuh: {len(CASES) - bad} ok, {bad} fallos")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
