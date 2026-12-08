#!/usr/bin/env python3
"""Arx contra un CrowdSec de verdad (CI, job crowdsec): sus decisiones aplicadas (y las que no se deben, rechazadas),
la baja de una decisión, y una alerta de Arx que CrowdSec convierte en decisión.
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
s.deliver([{"kind": "auth_bruteforce", "sev": "high", "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "id": "ci:1", "detail": "30 failed logins to SSH from 198.51.100.99", "target": {"ip": "198.51.100.99"}}])
alerts = json.loads(cscli("alerts", "list", "-o", "json") or "[]")
ok("la alerta de Arx está en CrowdSec", any(a.get("scenario") == "arx/auth_bruteforce" for a in alerts or []))
decs = cscli("decisions", "list", "-o", "json")
ok("y CrowdSec decidió bloquear esa IP", "198.51.100.99" in decs)
print(f"crowdsec: {'fallos ' + str(bad) if bad else 'todo bien'}")
sys.exit(1 if bad else 0)
