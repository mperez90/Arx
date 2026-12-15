#!/usr/bin/env python3
"""Comprueba, en un Linux con los paquetes instalados, que cada cita de execcaps_data.EVIDENCE sigue en la
documentación del programa: la página man (renderizada en ASCII, sin guiones de corte), la salida de --help o -h,
el manual info o la ayuda de vim. No ejecuta ninguna de las capacidades: solo busca el texto citado.

  python3 -I lab/execcaps/verify.py [--json FICHERO] [--show FUENTE] [NOMBRE…]

Sin nombres comprueba todas las entradas. Sale con 1 si alguna cita no aparece en una fuente presente; una fuente
ausente (paquete no instalado en esta distribución) se informa aparte y no hace fallar. --show FUENTE imprime el texto
de una fuente tal como se busca en él, p. ej. --show 'tar(1)'.
"""
from __future__ import annotations

import glob
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "..", "src", "arx", "modules", "execcaps_data.py")

# La gramática de una cita (la misma que exige tests/test_0112_execcaps_data.py):
#   cláusula ("; " cláusula)*      cláusula = FUENTE ": " «literal» (", " «literal»)* " → " cat (", " cat)*
CLAUSE = re.compile(r"^(?P<src>[^«»]+?): (?P<lits>«[^«»]+»(?:, «[^«»]+»)*) → (?P<cats>[a-z]+(?:, [a-z]+)*)$")
LIT = re.compile(r"«([^«»]+)»")
MAN = re.compile(r"^(?P<page>[A-Za-z0-9_.+-]+)\((?P<sec>[0-9][a-z0-9]*)\)$")

_cache: dict[str, str | None] = {}


def load():
    spec = importlib.util.spec_from_file_location("execcaps_data", DATA)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def clauses(evidence: str):
    for part in evidence.split("; "):
        m = CLAUSE.match(part)
        if not m:
            raise ValueError(f"cita mal formada: {part!r}")
        yield m["src"], LIT.findall(m["lits"]), m["cats"].split(", ")


def _norm(text: str) -> str:
    text = re.sub(r".\x08", "", text)                     # negrita y subrayado por sobreimpresión
    for a, b in (("‐", "-"), ("‑", "-"), ("−", "-"), ("‘", "'"), ("’", "'"),
                 ("“", '"'), ("”", '"')):
        text = text.replace(a, b)
    return re.sub(r"\s+", " ", text)


def _run(argv: list[str], env: dict | None = None) -> str | None:
    if not shutil.which(argv[0]):
        return None
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                           env={**os.environ, **(env or {})})
    except (OSError, subprocess.TimeoutExpired):
        return None
    out = (r.stdout + r.stderr).decode("utf-8", "replace")
    return out if out.strip() else None


def text_of(src: str) -> str | None:
    """El texto de una fuente, normalizado; None si no está en este sistema."""
    if src in _cache:
        return _cache[src]
    out = None
    m = MAN.match(src)
    if m:
        # ASCII, sin justificar ni cortar palabras, en una línea por párrafo
        out = _run(["man", "-E", "ascii", "--nh", "--nj", "-P", "cat", m["sec"], m["page"]],
                   env={"MANWIDTH": "4000", "LC_ALL": "C", "MAN_KEEP_FORMATTING": ""})
        if out and not _run(["man", "-w", m["sec"], m["page"]]):
            out = None
    elif src.startswith("info "):
        out = _run(["info", "--subnodes", "-o", "-", src[5:]], env={"LC_ALL": "C"})
    elif src == "vim :help":
        files = glob.glob("/usr/share/vim/vim*/doc/*.txt")
        out = "\n".join(open(f, encoding="utf-8", errors="replace").read() for f in sorted(files)) or None
    else:
        out = _run(shlex.split(src), env={"LC_ALL": "C", "NO_COLOR": "1", "COLUMNS": "4000"})
    _cache[src] = _norm(out) if out else None
    return _cache[src]


def found(lit: str, text: str) -> bool:
    lit = _norm(lit).strip()
    return re.search(r"(?<![A-Za-z0-9_-])" + re.escape(lit) + r"(?![A-Za-z0-9_])", text) is not None


def provenance(src: str) -> str:
    """Paquete y versión de la que sale una fuente (Debian: dpkg -S; RHEL: rpm -qf)."""
    m = MAN.match(src)
    path = None
    if m:
        p = _run(["man", "-w", m["sec"], m["page"]])
        path = p.strip().splitlines()[0] if p else None
    elif src.startswith("info "):
        p = _run(["info", "-w", src[5:]])
        path = p.strip().splitlines()[0] if p else None
    elif src == "vim :help":
        path = (sorted(glob.glob("/usr/share/vim/vim*/doc/various.txt")) or [None])[0]
    else:
        exe = shutil.which(shlex.split(src)[0])
        path = os.path.realpath(exe) if exe else None
    if not path:
        return "?"
    if shutil.which("dpkg-query"):
        p = _run(["dpkg", "-S", path])
        if p and ":" in p:
            pkg = p.split(":")[0].split(",")[0].strip()
            v = _run(["dpkg-query", "-W", "-f", "${Version}", pkg])
            return f"{pkg} {v.strip() if v else '?'}"
    if shutil.which("rpm"):
        p = _run(["rpm", "-qf", path])
        if p:
            return p.strip().splitlines()[0]
    return "?"


def main(argv: list[str]) -> int:
    out_json = None
    if argv[:1] == ["--show"]:
        print(text_of(argv[1]) or f"(fuente ausente: {argv[1]})")
        return 0
    if argv[:1] == ["--json"]:
        out_json, argv = argv[1], argv[2:]
    data = load()
    names = argv or sorted(data.CAPS)
    bad, absent, ok, report = 0, 0, 0, {}
    for name in names:
        rows = []
        for src, lits, cats in clauses(data.EVIDENCE[name]):
            text = text_of(src)
            if text is None:
                status, miss = "absent", []
                absent += 1
            else:
                miss = [lit for lit in lits if not found(lit, text)]
                status = "FAIL" if miss else "ok"
                bad += bool(miss)
                ok += not miss
            rows.append({"source": src, "status": status, "missing": miss, "cats": cats,
                         "from": provenance(src) if status != "absent" else None})
            if status != "ok":
                print(f"{status:6} {name:24} {src}: {', '.join(miss) or '(sin la fuente en este sistema)'}")
        report[name] = {"installed": shutil.which(name) is not None, "clauses": rows}
    srcs = sorted({r["source"] + " = " + r["from"] for v in report.values() for r in v["clauses"] if r["from"]})
    print(f"\n{len(names)} entradas · cláusulas: {ok} ok, {bad} FAIL, {absent} sin fuente en este sistema")
    print(f"{len(srcs)} fuentes consultadas")
    if out_json:
        with open(out_json, "w") as f:
            json.dump({"report": report, "sources": srcs}, f, indent=1, sort_keys=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
