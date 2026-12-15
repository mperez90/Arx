#!/usr/bin/env python3
"""Arx · regenerar `src/arx/modules/gtfobins_data.py` desde GTFOBins (0.1.2 · límites, L4-5). Lo usa quien mantiene
Arx, nunca un host defendido (el producto no va a la red para esto: la lista va empaquetada).

De GTFOBins (https://gtfobins.github.io, repositorio GTFOBins/GTFOBins.github.io, carpeta `_gtfobins`) se toman solo
HECHOS: qué programas tienen, con el contexto `sudo`, una función que da root (shell, command, reverse-shell,
bind-shell, file-write, library-load, privilege-escalation, download; `inherit` se resuelve hacia el programa del que
hereda) y cuáles de esas no necesitan ejecutar otro programa (file-write, library-load, download: siguen valiendo con
NOEXEC). No se copia ningún fragmento de código de GTFOBins (GPL-3.0): solo nombres y categorías.

Uso:  git clone --depth 1 https://github.com/GTFOBins/GTFOBins.github.io /tmp/gtfo
      python3 tools/gtfobins/refresh.py /tmp/gtfo > src/arx/modules/gtfobins_data.py
Necesita PyYAML (solo esta herramienta; Arx no).
"""
import json
import os
import re
import subprocess
import sys

import yaml

ROOT = {"shell", "command", "reverse-shell", "bind-shell", "file-write", "library-load", "privilege-escalation",
        "download"}
NOEXEC = {"file-write", "library-load", "download"}


def main(repo: str) -> None:
    d = os.path.join(repo, "_gtfobins")
    data = {}
    for name in sorted(os.listdir(d)):
        with open(os.path.join(d, name), encoding="utf-8") as f:
            docs = [x for x in yaml.safe_load_all(f.read()) if x]
        data[name] = docs[0] if docs else {}
    memo: dict = {}

    def resolve(name):
        doc = data.get(name) or {}
        return resolve(doc["alias"]) if doc.get("alias") else (name, doc)

    def funcs(name, seen=frozenset(), inherit=True):
        name, doc = resolve(name)
        if name in seen:
            return {}
        if inherit and name in memo:
            return memo[name]
        out: dict = {}
        for fn, entries in (doc.get("functions") or {}).items():
            for e in entries or []:
                if "sudo" not in (e.get("contexts") or {}):
                    continue
                if fn == "inherit":
                    if not inherit:
                        continue   # heredar es ejecutar el otro programa (un paginador, un editor): NOEXEC lo impide
                    for g, codes in funcs(e.get("from") or "", seen | {name}).items():
                        if g in ROOT:
                            out.setdefault(g, []).extend(codes)
                else:
                    out.setdefault(fn, []).append(e.get("code") or "")
        if inherit:
            memo[name] = out
        return out

    root, noexec, env = set(), set(), set()
    for n in data:
        fs = funcs(n)
        if ROOT & set(fs):
            root.add(n)
        if NOEXEC & set(funcs(n, inherit=False)):
            noexec.add(n)
        if any(fn in ROOT and any(re.match(r"^[A-Z_][A-Z0-9_]*=", c.strip()) for c in codes) for fn, codes in fs.items()):
            env.add(n)
    try:
        rev = subprocess.run(["git", "-C", repo, "log", "-1", "--format=%h %cs"], capture_output=True, text=True,
                             check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        rev = "?"

    def block(name, items, why):
        words = sorted(items)
        lines, cur = [], "    "
        for w in words:
            piece = json.dumps(w) + ", "
            if len(cur) + len(piece) > 118:
                lines.append(cur.rstrip())
                cur = "    "
            cur += piece
        lines.append(cur.rstrip())
        return f"# {why}\n{name} = frozenset({{\n" + "\n".join(lines) + "\n})\n"

    print(f'"""Arx · datos de GTFOBins para decidir si una concesión de sudo o doas equivale a root (0.1.2 · límites, L4-5).\n\n'
          f"Generado con tools/gtfobins/refresh.py desde GTFOBins {rev} (https://gtfobins.github.io). Solo nombres de\n"
          f"programas y categorías (hechos), sin ningún fragmento de su código. No editar a mano: regenerar.\n" + '"""\n')
    print(block("SUDO_ROOT", root, "con el contexto sudo, una función que da root (directa o heredada)"))
    print(block("SUDO_NOEXEC", noexec, "de ellos, los que lo consiguen por sí mismos, sin ejecutar otro programa ni heredar de "
                                       "otro (siguen valiendo con NOEXEC)"))
    print(block("SUDO_ENV", env, "y los que tienen una vía por una variable de entorno (con SETENV o !env_reset)"))


if __name__ == "__main__":
    main(sys.argv[1])
