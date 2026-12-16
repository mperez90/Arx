#!/usr/bin/env python3
"""El `arx.pyz` de Arx, siempre igual byte a byte desde el mismo código (revisión 0.1.2, 05-A7).

Antes había tres zipapps distintos con el mismo nombre: el del .deb, el del .rpm y el que subía la release (cada uno
con las fechas de sus ficheros en el disco de quien construía y el orden del sistema de ficheros), y nadie podía
comprobar que lo publicado salía del código del tag. Ahora hay un único constructor que usan el .deb, el .rpm, el
snap y la release, y el resultado solo depende del contenido de `src/` y de SOURCE_DATE_EPOCH
(https://reproducible-builds.org/specs/source-date-epoch/):

- fecha de cada entrada = SOURCE_DATE_EPOCH (o la del último commit; 1980-01-01 sin git), en UTC: un zip no guarda
  zona horaria y `zipfile` usaría la hora local;
- orden alfabético estable de las rutas, permisos fijos (0644 ficheros, 0755 directorios), sistema «Unix»;
- compresión deflate de nivel fijo; la cabecera `#!/usr/bin/env python3` y el `__main__.py` que escribe zipapp;
- fuera `__pycache__`, `*.pyc` y lo oculto (un `.DS_Store` de quien construye en un Mac).

Lo que queda fuera de nuestro control es la versión de zlib (zlib-ng da otro flujo deflate): por eso la CI construye y
comprueba en el mismo runner, y el job `reproducible` reconstruye desde cero y compara.

    python3 packaging/build-pyz.py OUT [--src DIR]
"""
from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP_EPOCH = 315532800          # 1980-01-01 00:00:00 UTC: lo más antiguo que un zip sabe guardar
INTERPRETER = "/usr/bin/env python3"
MAIN = "arx.cli:entry"         # el punto de entrada que conserva el código de salida (tests/test_core_packaging.py)
MAIN_TEMPLATE = "# -*- coding: utf-8 -*-\nimport {module}\n{module}.{fn}()\n"   # el de zipapp, literal


def source_date_epoch(root: str = ROOT) -> int:
    """SOURCE_DATE_EPOCH si viene dado; si no, la fecha del último commit; si no hay git (un tarball), 1980."""
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw:
        if not raw.isdigit():
            raise SystemExit(f"SOURCE_DATE_EPOCH is not a number of seconds: {raw!r}")
        return max(int(raw), ZIP_EPOCH)
    try:
        out = subprocess.run(["git", "-C", root, "log", "-1", "--format=%ct"], capture_output=True, text=True,
                             timeout=20)
        if out.returncode == 0 and out.stdout.strip().isdigit():
            return max(int(out.stdout.strip()), ZIP_EPOCH)
    except (OSError, subprocess.SubprocessError):
        pass
    return ZIP_EPOCH


def _included(rel: str) -> bool:
    parts = rel.split("/")
    return not any(p == "__pycache__" or p.startswith(".") for p in parts) and not rel.endswith((".pyc", ".pyo"))


def entries(src: str) -> list[tuple[str, str | None]]:
    """[(nombre en el zip, ruta en el disco o None si es un directorio)] en orden estable."""
    out = []
    for dirpath, dirnames, filenames in os.walk(src):
        # un __pycache__ o un directorio oculto: ni él ni lo de dentro
        dirnames[:] = sorted(d for d in dirnames if _included(d))
        rel_dir = os.path.relpath(dirpath, src).replace(os.sep, "/")
        if rel_dir != ".":
            out.append((rel_dir + "/", None))
        for name in sorted(filenames):
            rel = name if rel_dir == "." else f"{rel_dir}/{name}"
            path = os.path.join(dirpath, name)
            if _included(rel) and stat.S_ISREG(os.lstat(path).st_mode):
                out.append((rel, path))
    return sorted(out, key=lambda e: e[0])


def build(out: str, src: str = os.path.join(ROOT, "src"), epoch: int | None = None) -> str:
    epoch = source_date_epoch(os.path.dirname(os.path.abspath(src))) if epoch is None else max(epoch, ZIP_EPOCH)
    when = time.gmtime(epoch)[:6]
    module, fn = MAIN.split(":")

    def info(name: str, mode: int) -> zipfile.ZipInfo:
        zi = zipfile.ZipInfo(name, date_time=when)
        zi.create_system = 3                     # Unix, también si se construye en otro sistema
        zi.external_attr = (mode & 0xFFFF) << 16
        if name.endswith("/"):
            zi.external_attr |= 0x10             # MS-DOS «directorio», como lo escribe zipfile
            zi.compress_type = zipfile.ZIP_STORED
        else:
            zi.compress_type = zipfile.ZIP_DEFLATED
        return zi

    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    tmp = out + ".tmp"
    with open(tmp, "wb") as f:
        f.write(b"#!" + INTERPRETER.encode() + b"\n")
        with zipfile.ZipFile(f, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for name, path in entries(src):
                if path is None:
                    z.writestr(info(name, stat.S_IFDIR | 0o755), b"")
                else:
                    with open(path, "rb") as fh:
                        z.writestr(info(name, stat.S_IFREG | 0o644), fh.read(), compresslevel=9)
            z.writestr(info("__main__.py", stat.S_IFREG | 0o644), MAIN_TEMPLATE.format(module=module, fn=fn),
                       compresslevel=9)
    os.chmod(tmp, 0o755)
    os.replace(tmp, out)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build Arx's arx.pyz reproducibly.")
    ap.add_argument("out")
    ap.add_argument("--src", default=os.path.join(ROOT, "src"))
    a = ap.parse_args(argv)
    build(a.out, a.src)
    return 0


if __name__ == "__main__":
    sys.exit(main())
