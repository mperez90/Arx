#!/usr/bin/env python3
"""CI (GitHub Actions): las pruebas privadas de esta ejecución, sin que nada privado llegue a lo que se ve.

Los registros de Actions de un repositorio público los lee cualquiera, y un artefacto lo descarga cualquiera. Por eso
lo privado nunca está en el checkout (de donde salen los artefactos) ni escribe en el registro del paso: corre aparte,
con su salida a un fichero fuera del espacio de trabajo, y al registro solo va una línea con cifras. Esos ficheros se
cifran al final para la llave pública de la CI (.github/ci-log-key.asc) y se suben como artefacto `private-log`
(private-log.gpg, 7 días). La privada vive fuera de GitHub; DevelopDocs/coord/ci-log-descifrar.sh lo descifra.

  prepare        después del checkout del repositorio privado (en ./arx-pruebas; solo push y workflow_dispatch del
                 propio repositorio con el secreto ARX_PRIVATE_TESTS_KEY): lo SACA del espacio de trabajo a
                 $RUNNER_TEMP/arx-pruebas y exporta ARX_PRIVATE_TESTS, ARX_PRIVATE_LOGS y ARX_PRIVATE_LOG (con este,
                 scripts/run_tests.py corre lo privado aparte y sellado). Con ARX_PRIVATE_DEMO=true, en lugar del
                 repositorio privado, uno de juguete (para ver el mecanismo sin él). Sin nada: la suite pública
                 sola, y se dice; en una etiqueta vX.Y.Z del repositorio ya partido (tests/PRIVATE_TESTS.md), error.
  tree DIR       una COPIA del checkout en DIR (fuera del espacio de trabajo) con lo privado encima, para los labs y
                 las pruebas del Worker; nunca pisa un fichero público (la misma ruta en los dos es un error).
  sealed --label L -- ORDEN…   la orden, con toda su salida a $ARX_PRIVATE_LOGS/<L>.log; al registro, una línea.
  seal           empaqueta $ARX_PRIVATE_LOGS y lo cifra para la llave de la CI en $RUNNER_TEMP/private-log.gpg
                 (--key, --logs y --out para otra llave u otros sitios; lo usan las pruebas). Se puede repetir
                 mientras algo sigue escribiendo allí: es una instantánea, y lo que no se pueda leer se anota.
  stress-env     para field-stress.yml: de dónde sale lab/stress-lab.sh y adónde va todo lo del lab de campo
                 (con el stress privado, también lo de field-lab.sh y su registrador: a lo sellado).
"""
from __future__ import annotations

import filecmp
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIR = "arx-pruebas"
MARKER = os.path.join("tests", "PRIVATE_TESTS.md")
KEY = os.path.join(ROOT, ".github", "ci-log-key.asc")
SKIP = {"__pycache__", ".DS_Store"}
TOP_SKIP = {"README.md"}
DEMO_MARK = "ARX-DEMO-PRIVADA"


def _env_out(name: str, lines: dict) -> None:
    path = os.environ.get(name)
    if path:
        with open(path, "a", encoding="utf-8") as f:
            for k, v in lines.items():
                f.write(f"{k}={v}\n")


def _runner_temp() -> str:
    return os.environ.get("RUNNER_TEMP") or tempfile.gettempdir()


def overlay(priv: str, root: str = ROOT) -> int:
    """Copia los ficheros de priv encima de root (misma ruta relativa). Devuelve cuántos copió."""
    n = 0
    for d, dirs, files in os.walk(priv):
        rel_d = os.path.relpath(d, priv)
        dirs[:] = sorted(x for x in dirs if x not in SKIP and not (rel_d == "." and x.startswith(".")))
        for f in sorted(files):
            if f in SKIP or (rel_d == "." and (f in TOP_SKIP or f.startswith("."))):
                continue
            src, dst = os.path.join(d, f), os.path.normpath(os.path.join(root, rel_d, f))
            if os.path.lexists(dst):
                if os.path.isfile(dst) and filecmp.cmp(src, dst, shallow=False):
                    continue
                raise SystemExit("::error::la misma ruta está en el checkout y en las pruebas privadas")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            n += 1
    return n


def write_demo(dest: str) -> None:
    """Un repositorio privado de juguete: pruebas que pasan e imprimen un marcador (por la salida, por la de error y
    desde un proceso hijo), para comprobar en una ejecución de verdad que no llega al registro público."""
    files = {
        "tests/test_zz_demo_privada.py": f'''"""Demo del repositorio privado de pruebas (de juguete): nada de aquí debe verse en el registro."""
import subprocess
import sys
import unittest


class DemoPrivada(unittest.TestCase):
    def test_imprime_por_todas_partes(self):
        print("{DEMO_MARK} stdout")
        print("{DEMO_MARK} stderr", file=sys.stderr)
        subprocess.run([sys.executable, "-c", "print('{DEMO_MARK} hijo')"], check=True)

    def test_otra(self):
        self.assertTrue("{DEMO_MARK}")
''',
        "tools/network-worker/test/zz-demo-privada.test.mjs": f'''// Demo del repositorio privado de pruebas (de juguete).
import assert from "node:assert/strict";
import {{ test }} from "node:test";

test("demo privada", () => {{
  console.log("{DEMO_MARK} worker");
  assert.equal(1, 1);
}});
''',
        "README.md": "repositorio privado de juguete (demo de la CI)\n",
    }
    for rel, text in files.items():
        path = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


def cmd_prepare(argv: list[str]) -> int:
    rt = _runner_temp()
    dest = os.path.join(rt, DIR)
    checkout = os.path.join(ROOT, DIR)
    tag = os.environ.get("GITHUB_REF", "").startswith("refs/tags/v")
    split = os.path.exists(os.path.join(ROOT, MARKER))
    if os.environ.get("ARX_PRIVATE_DEMO", "").lower() == "true" and not tag:
        shutil.rmtree(dest, ignore_errors=True)
        write_demo(dest)
        what = "de juguete (demo)"
    elif os.path.isdir(checkout) and os.listdir(checkout):
        shutil.rmtree(dest, ignore_errors=True)
        shutil.move(checkout, dest)                  # fuera del espacio de trabajo: ningún artefacto lo alcanza
        what = "sí"
    else:
        shutil.rmtree(checkout, ignore_errors=True)
        if tag:
            # una versión sale con la suite entera: sin lo privado la etiqueta no pasa, esté o no partido el repositorio
            print("::error::una etiqueta de versión necesita las pruebas privadas (secreto ARX_PRIVATE_TESTS_KEY y "
                  "el repositorio privado)")
            return 1
        release = os.environ.get("GITHUB_REF", "").startswith("refs/heads/release/")
        level = "warning" if split or release else "notice"
        print(f"::{level}::pruebas privadas: no (pull_request, fork o sin el secreto): solo la suite pública")
        return 0
    logs = os.path.join(rt, "private-logs")
    os.makedirs(logs, exist_ok=True)
    os.chmod(logs, 0o777)                            # test-el escribe ahí desde su contenedor, con otro usuario
    _env_out("GITHUB_ENV", {"ARX_PRIVATE_TESTS": dest, "ARX_PRIVATE_LOGS": logs,
                            "ARX_PRIVATE_LOG": os.path.join(logs, "tests.log")})
    print(f"::notice::pruebas privadas: {what}; corren aparte, con la salida sellada (artefacto private-log, cifrado)")
    return 0


def cmd_tree(argv: list[str]) -> int:
    if not argv:
        print("uso: ci_private_tests.py tree DIR", file=sys.stderr)
        return 2
    dest, priv = os.path.abspath(argv[0]), os.environ.get("ARX_PRIVATE_TESTS", "")
    if os.path.commonpath([dest, ROOT]) == ROOT:
        print("::error::la copia con lo privado no puede ir dentro del espacio de trabajo")
        return 2
    shutil.rmtree(dest, ignore_errors=True)
    shutil.copytree(ROOT, dest, symlinks=True, ignore=shutil.ignore_patterns(".git", DIR, "__pycache__"))
    n = overlay(priv, dest) if priv and os.path.isdir(priv) else 0
    _env_out("GITHUB_ENV", {"ARX_PRIVATE_TREE": dest})
    print(f"copia con lo privado encima: {n} ficheros privados")
    return 0


def _slug(label: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-") or "privado"


def cmd_sealed(argv: list[str]) -> int:
    label, log = "privado", None
    while argv and argv[0] != "--":
        if argv[0] == "--label" and len(argv) > 1:
            label, argv = argv[1], argv[2:]
        elif argv[0] == "--log" and len(argv) > 1:
            log, argv = argv[1], argv[2:]
        else:
            print(f"opción desconocida: {argv[0]}", file=sys.stderr)
            return 2
    cmd = argv[1:]
    if not cmd:
        print("uso: ci_private_tests.py sealed --label L -- ORDEN…", file=sys.stderr)
        return 2
    logs = os.environ.get("ARX_PRIVATE_LOGS") or os.path.join(_runner_temp(), "private-logs")
    os.makedirs(logs, exist_ok=True)
    log = log or os.path.join(logs, _slug(label) + ".log")
    start = os.path.getsize(log) if os.path.exists(log) else 0
    with open(log, "ab") as out:
        out.write(f"$ {' '.join(cmd)}\n".encode())
        out.flush()
        rc = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT).returncode
    with open(log, "rb") as f:
        f.seek(start)
        tail = f.read().decode("utf-8", "replace")
    tests = re.findall(r"(?m)^ℹ tests (\d+)$", tail)          # node --test
    fails = re.findall(r"(?m)^ℹ fail (\d+)$", tail)
    if tests:
        n, k = int(tests[-1]), int(fails[-1]) if fails else 0
        line = f"{label}: {n}, " + ("OK" if rc == 0 and not k else f"{k or '?'} fallos")
    else:
        line = f"{label}: " + ("OK" if rc == 0 else f"fallo (código {rc})")
    print(("✓ " if rc == 0 else "✗ ") + line, flush=True)
    return rc


def _snapshot(logs: str, bundle: str) -> None:
    """Lo que hay ahora en logs, a un tar.gz: cada fichero, con lo que tenga al leerlo (puede seguir creciendo o
    cambiar mientras tanto); lo que no se pueda leer (de otro usuario, borrado a medias) se anota en SIN-LEER.txt."""
    def add(t: tarfile.TarFile, rel: str, data: bytes) -> None:
        info = tarfile.TarInfo(rel)
        info.size, info.mtime, info.mode = len(data), int(time.time()), 0o644
        t.addfile(info, io.BytesIO(data))

    unread = []
    with tarfile.open(bundle, "w:gz") as t:
        for d, dirs, files in os.walk(logs):
            dirs.sort()
            for name in sorted(files):
                path = os.path.join(d, name)
                rel = os.path.join("private-logs", os.path.relpath(path, logs))
                if os.path.islink(path):
                    unread.append(f"{rel}: enlace, no se sigue")
                    continue
                try:
                    with open(path, "rb") as f:
                        data = f.read()
                except OSError as e:
                    unread.append(f"{rel}: {e.strerror or e}")
                    continue
                add(t, rel, data)
        if unread:
            add(t, os.path.join("private-logs", "SIN-LEER.txt"), ("\n".join(unread) + "\n").encode())


def cmd_seal(argv: list[str]) -> int:
    opts = {"--key": KEY, "--logs": os.environ.get("ARX_PRIVATE_LOGS", ""),
            "--out": os.path.join(_runner_temp(), "private-log.gpg")}
    it = iter(argv)
    for a in it:
        if a in opts:
            opts[a] = next(it, "")
        else:
            print(f"opción desconocida: {a}", file=sys.stderr)
            return 2
    logs = opts["--logs"]
    if not logs or not os.path.isdir(logs) or not any(os.scandir(logs)):
        print("nada que sellar")
        _env_out("GITHUB_OUTPUT", {"sealed": "false"})
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        bundle = os.path.join(tmp, "private-logs.tar.gz")
        _snapshot(logs, bundle)
        r = subprocess.run(["gpg", "--batch", "--yes", "--quiet", "--trust-model", "always", "--no-tty",
                            "--homedir", tmp, "--recipient-file", opts["--key"], "--output", opts["--out"],
                            "--encrypt", bundle], capture_output=True, text=True)
    if r.returncode != 0:
        print("::error::no se pudo cifrar el registro privado (gpg: código %d)" % r.returncode)
        return 1
    _env_out("GITHUB_OUTPUT", {"sealed": "true"})
    print(f"registro privado cifrado: {os.path.getsize(opts['--out'])} bytes")
    return 0


def cmd_stress_env(argv: list[str]) -> int:
    """STRESS: cómo lanzar lab/stress-lab.sh; STRESS_OUT: adónde va todo lo del lab de campo (field-lab.sh, su
    registrador de vuelo, el stress y el resumen); STRESS_SEALED: si eso va a lo sellado. Con el stress privado, a los
    registros sellados en vez de a field-out, que se sube tal cual: lo que Arx registra durante el stress también
    cuenta lo que el stress hace."""
    tree = os.environ.get("ARX_PRIVATE_TREE", "")
    lab = os.path.join(tree, "lab", "stress-lab.sh") if tree else ""
    if lab and os.path.exists(lab) and os.environ.get("ARX_PRIVATE_LOGS"):
        logs = os.environ["ARX_PRIVATE_LOGS"]
        here = os.path.abspath(__file__)
        out = {"STRESS": f"python3 {here} sealed --label stress -- bash {lab}", "STRESS_OUT": f"{logs}/field-out",
               "STRESS_SEALED": "true"}
    else:
        out = {"STRESS": "bash lab/stress-lab.sh", "STRESS_OUT": "field-out", "STRESS_SEALED": "false"}
    for k, v in out.items():
        print(f"{k}={v}")
    return 0


COMMANDS = {"prepare": cmd_prepare, "tree": cmd_tree, "sealed": cmd_sealed, "seal": cmd_seal,
            "stress-env": cmd_stress_env}


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in COMMANDS:
        print("uso: ci_private_tests.py {%s} …" % "|".join(COMMANDS), file=sys.stderr)
        return 2
    if argv[0] in ("prepare", "tree") and os.environ.get("GITHUB_ACTIONS") != "true":
        print("solo para la CI (mueve y copia ficheros del checkout); en local: scripts/run_tests.py", file=sys.stderr)
        return 2
    return COMMANDS[argv[0]](argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
