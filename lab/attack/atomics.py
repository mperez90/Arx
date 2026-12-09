#!/usr/bin/env python3
"""Cobertura ATT&CK de Arx, medida con Atomic Red Team (W12, 0.1.0). SOLO en una VM de laboratorio.

Corre DENTRO de la VM, como root, con Arx instalado y en marcha. Por cada prueba Linux (sh/bash) de las técnicas
pedidas, del commit fijado de redcanaryco/atomic-red-team: comprueba sus requisitos (y los consigue si sabe), ejecuta
el comando con sus argumentos por defecto, espera a que Arx registre algo nuevo, ejecuta su limpieza y anota:

  · detected       hubo un incidente nuevo con esa técnica (o su técnica padre) en su ATT&CK;
  · other          hubo incidente nuevo, con otra técnica (Arx lo vio, lo nombró distinto);
  · missed         nada nuevo en el registro;
  · skipped        no aplicable aquí (requisitos que no se cumplen, ficheros de Atomic que no se bajan, Windows…);
  · failed         el comando falló aquí (una prueba de FreeBSD, una ruta de otra distribución): no cuenta.

Pruebas cuya carga es SOLO un comentario de shell (`echo '# Atomic was here' >> /etc/profile`): un comentario no se
ejecuta nunca, y Arx compara la configuración por su efecto, sin comentarios, así que no avisa. Si no se detecta, se
repite como variante con una orden de verdad delante del comentario (`echo arxlab-atomic >/dev/null # …`), con copia
de seguridad de los ficheros a los que añade (`>> fichero`) y vuelta atrás al terminar; la fila lo dice (`variant`).

Contextos (`--context`): «session» (root desde una sesión, como un administrador: Arx no trata al operador como
atacante) y «service» (cada prueba corre como un servicio transitorio de systemd, como root: lo que haría un servicio
comprometido, el modelo de amenaza de Arx). La limpieza, siempre desde la sesión.

  python3 atomics.py --commit <sha> --techniques T1053.003,T1136.001 --out /tmp/atomics.json

Seguridad: se niega a correr sin el marcador /etc/arxlab-attack (lo crea el lab en la VM): esto ejecuta técnicas de
ataque de verdad (crea cuentas, toca cron, carga módulos…). La limpieza de cada prueba se ejecuta siempre.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

import yaml

MARKER = "/etc/arxlab-attack"
RAW = "https://raw.githubusercontent.com/redcanaryco/atomic-red-team/{commit}/atomics/{t}/{t}.yaml"
LOG = "/var/lib/arx/incidents.jsonl"
SHELLS = {"sh": ["/bin/sh", "-c"], "bash": ["/bin/bash", "-c"]}


def fetch(commit: str, technique: str) -> dict | None:
    try:
        with urllib.request.urlopen(RAW.format(commit=commit, t=technique), timeout=30) as r:
            return yaml.safe_load(r.read())
    except Exception as e:  # noqa: BLE001
        print(f"  {technique}: no se pudo bajar ({e})", file=sys.stderr)
        return None


def fill(text: str, args: dict) -> str:
    for k, v in (args or {}).items():
        text = text.replace("#{" + k + "}", str(v.get("default", "")))
    return text


def sh(executor: str, cmd: str, timeout: int = 90, context: str = "session") -> tuple[int, str]:
    argv = SHELLS[executor] + [cmd]
    if context == "service":   # un servicio transitorio de systemd (system.slice), como root
        argv = ["systemd-run", "--quiet", "--wait", "--pipe", "--collect", "-p", "User=root",
                "-p", f"RuntimeMaxSec={timeout}", "--setenv=HOME=/root", *argv]
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 10, stdin=subprocess.DEVNULL)
        return r.returncode, (r.stdout + r.stderr)[-2000:]
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def settle(quiet_s: int = 8, max_s: int = 90) -> None:
    """Espera a que Arx deje de escribir (lo que provocó la prueba anterior no se atribuye a esta)."""
    last, t0, n = time.time(), time.time(), lines()
    while time.time() - t0 < max_s:
        time.sleep(2)
        now = lines()
        if now != n:
            n, last = now, time.time()
        elif time.time() - last >= quiet_s:
            return


def lines() -> int:
    try:
        with open(LOG, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def new_incidents(since: int) -> list[dict]:
    sys.path.insert(0, "/usr/lib/arx/arx.pyz")
    from arx.export import schema
    out = []
    try:
        with open(LOG, encoding="utf-8", errors="replace") as f:
            for i, raw in enumerate(f):
                if i < since:
                    continue
                try:
                    obj = json.loads(raw)
                except ValueError:
                    continue
                ev = schema.event_of(obj)
                if not ev or ev.get("kind") in ("chain_genesis", "chain_seal", "operator_action"):
                    continue
                out.append({"at": ev.get("at"), "sev": ev.get("sev"), "kind": ev.get("kind"),
                            "detail": str(ev.get("detail") or "")[:240],
                            "mitre": [m.get("id") for m in ev.get("mitre") or []],
                            "action": (ev.get("action") or {}).get("status")})
    except OSError:
        pass
    return out


def matches(technique: str, mitre: list[str]) -> bool:
    parent = technique.split(".")[0]
    return any(m == technique or m.split(".")[0] == parent for m in mitre)


_APPEND_RE = re.compile(r">>\s*([~/][^\s;&|'\"]+)")
VARIANT = "echo arxlab-atomic >/dev/null "


def comment_only(args: dict, cmd: str) -> list[str]:
    """Los argumentos usados en la orden cuyo valor por defecto es solo un comentario de shell."""
    return [k for k, v in (args or {}).items() if "#{" + k + "}" in cmd and isinstance(v, dict)
            and str(v.get("default", "")).lstrip().startswith("#")]


def append_targets(cmd: str) -> list[str]:
    return sorted({t.replace("~", "/root", 1) if t.startswith("~") else t for t in _APPEND_RE.findall(cmd)})


def attempt(tech: str, ex: dict, args: dict, wait: int, context: str) -> dict:
    """Una ejecución: el comando, la espera de un incidente nuevo y la limpieza de Atomic."""
    cmd = fill(ex.get("command") or "", args)
    settle()
    since = lines()
    t0 = time.time()
    rc, out = sh(ex["name"], cmd, context=context)
    first = None
    deadline = time.time() + wait
    while time.time() < deadline:
        if [g for g in new_incidents(since) if matches(tech, g["mitre"])]:
            first = time.time() - t0
            break
        time.sleep(2)
    got = new_incidents(since)
    clean = fill(ex.get("cleanup_command") or "", args)
    if clean:
        sh(ex["name"], clean, 120)
    hit = [g for g in got if matches(tech, g["mitre"])]
    result = "detected" if hit else ("other" if got else ("failed" if rc not in (0, 124) else "missed"))
    return {"result": result, "rc": rc, "seconds": round(first, 1) if first is not None else None,
            "incidents": (hit or got)[:3], "output": out[-400:] if result == "missed" else ""}


# Lo que reinicia o apaga la máquina no mide a Arx: corta el laboratorio (por SSH, la sesión; medido en Hetzner con
# «Reboot Linux Host via Kernel System Request», T1685: los dos servidores reiniciados y los resultados perdidos)
# Y lo que escribe sin fin en un fichero («Delete log files via cat utility»: `cat /dev/zero > /var/log/messages`, 36 GB de
# ceros en sus 90 s; el servidor de Ubuntu se quedó sin disco y la medición se cortó)
SETTLE_S = 40   # un barrido (30 s) y su margen
_DESTRUCTIVE_RE = re.compile(r"/proc/sysrq-trigger|\b(?:reboot|shutdown|halt|poweroff)\b|\binit\s+[06]\b|"
                             r"\bsystemctl\s+(?:reboot|poweroff|halt|kexec)\b|"
                             r"\bcat\s+/dev/(?:zero|urandom|random)\s*>|"
                             r"\bdd\s+(?![^;&|\n]*\bcount=)[^;&|\n]*\bif=/dev/(?:zero|urandom|random)\b")


def run_test(tech: str, test: dict, wait: int, context: str = "session") -> dict:
    row = {"technique": tech, "name": test.get("name"), "guid": test.get("auto_generated_guid")}
    ex = test.get("executor") or {}
    if "linux" not in (test.get("supported_platforms") or []):
        return {**row, "result": "skipped", "why": "not for Linux"}
    if ex.get("name") not in SHELLS:
        return {**row, "result": "skipped", "why": f"executor {ex.get('name')}"}
    args = test.get("input_arguments") or {}
    cmd = fill(ex.get("command") or "", args)
    if _DESTRUCTIVE_RE.search(cmd):
        return {**row, "result": "skipped", "why": "reboots or halts the host: not run in the lab"}
    if "PathToAtomicsFolder" in cmd or "$PathToAtomicsFolder" in json.dumps(args):
        return {**row, "result": "skipped", "why": "needs Atomic's own files"}
    settled = False
    for dep in test.get("dependencies") or []:
        pre = fill(dep.get("prereq_command") or "", args)
        if pre and sh(test.get("dependency_executor_name", ex["name"]), pre, 60)[0] != 0:
            get = fill(dep.get("get_prereq_command") or "", args)
            if "PathToAtomicsFolder" in get or not get or \
                    sh(test.get("dependency_executor_name", ex["name"]), get, 300)[0] != 0 or \
                    sh(test.get("dependency_executor_name", ex["name"]), pre, 60)[0] != 0:
                return {**row, "result": "skipped", "why": f"prerequisite: {str(dep.get('description'))[:120]}"}
            settled = True
    if settled:
        # lo que el requisito acaba de poner (una regla DROP que la prueba quita) existía antes en un servidor de verdad:
        # se deja que el guardián lo vea como estado previo (ATT&CK A5: añadida y quitada en 1 s, no había «antes»)
        time.sleep(SETTLE_S)
    # lo que la prueba añade con `>>` vuelve a estar como estaba al terminar (la limpieza de Atomic no siempre lo deja
    # igual: «Append to the system shell profile» borra otro texto del que añade)
    targets = append_targets(cmd)
    backup = {}
    for t in targets:
        try:
            with open(t, "rb") as f:
                backup[t] = f.read()
        except OSError:
            backup[t] = None
    try:
        first = attempt(tech, ex, args, wait, context)
        comment = comment_only(args, ex.get("command") or "")
        if first["result"] == "detected" or not comment:
            return {**row, **first}
        # la carga por defecto es un comentario: lo que se mide es si un COMANDO añadido ahí se ve
        var_args = {k: ({**v, "default": VARIANT + str(v.get("default", ""))} if k in comment else v)
                    for k, v in args.items()}
        second = attempt(tech, ex, var_args, wait, context)
        return {**row, **second, "variant": "the default payload is only a shell comment, which never runs and Arx "
                "ignores by design; measured with a command in front of it", "default_result": first["result"]}
    finally:
        for t, data in backup.items():
            try:
                if data is None:
                    if os.path.exists(t):
                        os.unlink(t)
                else:
                    with open(t, "r+b") as f:   # el mismo inodo, dueño y modo
                        f.write(data)
                        f.truncate()
            except OSError:
                pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--commit", required=True)
    ap.add_argument("--techniques", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--wait", type=int, default=45)
    ap.add_argument("--only", default="", help="solo las pruebas cuyo nombre contenga esto (depurar)")
    ap.add_argument("--context", choices=("session", "service"), default="session")
    a = ap.parse_args()
    if os.geteuid() != 0 or not os.path.exists(MARKER):
        print(f"refusing: needs root and the lab marker {MARKER}", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[0-9a-f]{40}", a.commit):
        print("the commit is a 40-character sha", file=sys.stderr)
        return 2
    rows = []
    for tech in [t.strip() for t in a.techniques.split(",") if t.strip()]:
        doc = fetch(a.commit, tech)
        if not doc:
            rows.append({"technique": tech, "result": "skipped", "why": "could not fetch"})
            continue
        for test in doc.get("atomic_tests") or []:
            if a.only and a.only not in str(test.get("name")):
                continue
            r = run_test(tech, test, a.wait, a.context)
            print(f"  {tech:10} {r['result']:9} {str(r.get('seconds') or ''):>5}  {r.get('name')}", flush=True)
            rows.append(r)
            _save(a, rows)          # tras cada prueba: un corte no se lleva lo medido
            time.sleep(3)
    _save(a, rows)
    return 0


def _save(a, rows: list) -> None:
    tmp = a.out + ".tmp"
    with open(tmp, "w") as f:
        json.dump({"commit": a.commit, "context": a.context, "at": time.time(), "rows": rows}, f, indent=1)
    os.replace(tmp, a.out)


if __name__ == "__main__":
    sys.exit(main())
