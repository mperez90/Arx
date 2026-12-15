#!/usr/bin/env python3
"""Arx contra un CrowdSec de verdad (CI, job crowdsec): sus decisiones aplicadas (y las que no se deben, rechazadas),
la baja de una decisión, y las alertas de Arx: con decisión de bloqueo lo que Arx bloqueó aquí, sin ella lo que solo
avisó.
  python3 lab/crowdsec/check.py <contenedor> <clave de bouncer> <id de máquina> <contraseña>"""
import json
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "src"))
d = tempfile.mkdtemp()
os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = f"{d}/s", f"{d}/c"

from arx import config  # noqa: E402
from arx.export import sinks  # noqa: E402
from arx.modules import crowdsec  # noqa: E402

container, bouncer_key, machine, password = sys.argv[1:5]
bad = 0


def ok(name, cond, extra=""):
    global bad
    print(f"{'✓' if cond else '✗'} {name} {extra}")
    bad += 0 if cond else 1


def cscli(*args):
    return subprocess.run(["docker", "exec", container, "cscli", *args], capture_output=True, text=True, check=True).stdout


config.save_config({"crowdsec": {"lapi": "http://127.0.0.1:8080"}})
config.save_secrets({crowdsec.SECRET: bouncer_key, "export_cs_password": password})
scripts = []
runner = lambda s: scripts.append(s) or True  # noqa: E731

out = crowdsec.handle(crowdsec.fetch(True), runner=runner, never=set())
text = "".join(scripts)
ok("185.220.101.5 aplicada", "185.220.101.5 timeout" in text, out)
ok("el rango 203.0.113.0/24 aplicado", "203.0.113.0/24 timeout" in text)
ok("el rango 10.0.0.0/8 rechazado (más ancho que /16)", "10.0.0.0/8" not in text and out["refused"] >= 1)

cscli("decisions", "delete", "--ip", "185.220.101.5")
scripts.clear()
out = crowdsec.handle(crowdsec.fetch(False), runner=runner, never=set())
ok("la baja llega y se quita", "delete element inet arx cs_block4 { 185.220.101.5 }" in "".join(scripts), out)

s = sinks.build({"name": "cs", "type": "crowdsec", "machine_id": machine, "lapi": "http://127.0.0.1:8080"})
now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
# 185.220.101.99: Arx la bloqueó aquí (action.applied) → decisión para toda la flota; 185.220.101.98: solo un aviso.
# 0.1.2 (contención-identidad, revisión D2): un escaneo es solo SYN, que cualquiera falsifica: no sale a CrowdSec
s.deliver([{"kind": "auth_bruteforce", "sev": "high", "at": now, "id": "ci:1", "target": {"ip": "185.220.101.99"},
            "detail": "30 failed logins to SSH from 185.220.101.99", "action": {"tier": 1, "applied": True}},
           {"kind": "credential_guessed", "sev": "high", "at": now, "id": "ci:2", "target": {"ip": "185.220.101.98"},
            "detail": "password guessed from 185.220.101.98", "action": {"tier": 0}},
           {"kind": "port_scan", "sev": "high", "at": now, "id": "ci:3", "target": {"ip": "185.220.101.97"},
            "detail": "port scan from 185.220.101.97", "action": {"tier": 1, "applied": True}}])
alerts = json.loads(cscli("alerts", "list", "-o", "json") or "[]")
scenarios = {a.get("scenario") for a in alerts or []}
ok("las alertas de Arx están en CrowdSec", {"arx/auth_bruteforce", "arx/credential_guessed"} <= scenarios)
ok("pero no un escaneo (solo SYN, falsificable)", "arx/port_scan" not in scenarios, scenarios)
decs = cscli("decisions", "list", "-o", "json")
ok("y CrowdSec bloquea la IP que Arx bloqueó", "185.220.101.99" in decs, decs[:300])
ok("pero no la que Arx solo avisó", "185.220.101.98" not in decs)
scripts.clear()
out = crowdsec.handle(crowdsec.fetch(False), runner=runner, never=set())
ok("y la decisión vuelve por la LAPI a los bouncers (este mismo Arx incluido)",
   "185.220.101.99" in "".join(scripts), out)
print(f"crowdsec: {'fallos ' + str(bad) if bad else 'todo bien'}")
sys.exit(1 if bad else 0)
