#!/usr/bin/env python3
"""Arx · la declaración de publicación del mantenedor (0.1.2 · lim-confianza, L3-4). Ver src/arx/relsig.py.

El mantenedor, en SU máquina, desde el commit etiquetado y en el contenedor de construcción fijado (los paquetes son
reproducibles: dan los mismos bytes que los de la CI):

    packaging/in-builder.sh …                                   # construye dist/ como la CI
    python3 packaging/release-statement.py build --version 0.1.2 --commit "$(git rev-parse HEAD)" \\
        --maintainers packaging/maintainers.allowed \\
        dist/arx_all.deb dist/arx.noarch.rpm dist/arx.pyz packaging/install.sh > release.json
    ssh-keygen -Y sign -f ~/.ssh/id_ed25519_sk -n arx-release release.json   # toca la llave: release.json.sig
    python3 packaging/release-statement.py tag-message --statement release.json --sig release.json.sig > msg
    git tag -a v0.1.2 -F msg && git push origin v0.1.2      # la etiqueta anotada lleva la declaración

La CI (job repos, versión estable) comprueba la declaración con las llaves de la versión ANTERIOR (`verify`), que sus
resúmenes son los de lo que ella construyó, la mete en el .deb (`embed`, miembro `_arx-release`) y la publica en
Pages (releases/<versión>.json[.sig]) para los clientes rpm. Rotar las llaves del mantenedor: el fichero nuevo y su
firma con una vigente (`sign-rotation` imprime lo que hay que firmar con contexto propio).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import relsig  # noqa: E402

_STABLE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?$")
BEGIN, END = "-----BEGIN ARX RELEASE STATEMENT-----", "-----END ARX RELEASE STATEMENT-----"
ROT = "-----ARX MAINTAINERS ROTATION-----"


def _ssh_sig(text: str) -> str | None:
    m = re.search(r"-----BEGIN SSH SIGNATURE-----.*?-----END SSH SIGNATURE-----", text, re.S)
    return m.group(0) + "\n" if m else None


def _names(paths: list[str]) -> dict[str, str]:
    return {os.path.basename(p): p for p in paths}


def previous_stable(current: str, tags: list[str]) -> str | None:
    """La etiqueta estable más alta por debajo de `current` (de cuyo commit salen las llaves que valen)."""
    def key(t):
        m = _STABLE.match(t)
        return tuple(int(x or 0) for x in m.groups()) if m else None
    cur = key(current)
    older = [t for t in tags if key(t) is not None and cur is not None and key(t) < cur]
    return max(older, key=key) if older else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="release-statement")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--version", required=True)
    b.add_argument("--commit", required=True)
    b.add_argument("--maintainers", required=True)
    b.add_argument("files", nargs="+")
    v = sub.add_parser("verify")
    v.add_argument("--statement", required=True)
    v.add_argument("--sig", required=True)
    v.add_argument("--maintainers", required=True, help="the maintainer keys of the PREVIOUS stable release")
    v.add_argument("--current-maintainers", help="this tag's file: if it changed, its rotation signature must verify")
    v.add_argument("--rotation-sig")
    v.add_argument("--version")
    v.add_argument("--allow-software-keys", action="store_true", help=argparse.SUPPRESS)   # solo el laboratorio
    v.add_argument("files", nargs="+")
    e = sub.add_parser("embed")
    e.add_argument("--statement", required=True)
    e.add_argument("--sig", required=True)
    e.add_argument("deb")
    r = sub.add_parser("sign-rotation", help="print the bytes a current key must sign for a new maintainers file")
    r.add_argument("new_file")
    p = sub.add_parser("previous-tag")
    p.add_argument("current")
    t = sub.add_parser("tag-message", help="the annotated tag message that carries the statement and its signature")
    t.add_argument("--statement", required=True)
    t.add_argument("--sig", required=True)
    t.add_argument("--rotation-sig")
    ft = sub.add_parser("from-tag", help="extract release.json, its .sig (and a rotation .sig) from a tag message")
    ft.add_argument("message")
    ft.add_argument("outdir")
    at = sub.add_parser("all-from-tags", help="N4: every tag's statement into OUTDIR/<version>.json(.sig); prints the "
                                             "versions (for the Arx-Releases field of the signed repository index)")
    at.add_argument("outdir")
    a = ap.parse_args(argv)

    if a.cmd == "build":
        with open(a.maintainers, encoding="ascii") as f:
            mt = f.read()
        st = relsig.build(a.version, a.commit, _names(a.files), mt)
        sys.stdout.buffer.write(relsig.canonical(st))
        return 0
    if a.cmd == "verify":
        with open(a.maintainers, encoding="ascii") as f:
            keys = relsig.read_maintainers(f.read())
        if not keys:
            print("no maintainer key in the previous release: nothing to check", file=sys.stderr)
            return 0
        if a.current_maintainers:
            with open(a.current_maintainers, encoding="ascii") as f:
                cur = f.read()
            if relsig.read_maintainers(cur) != keys:
                sig = open(a.rotation_sig, encoding="ascii").read() if a.rotation_sig else ""
                if not relsig.rotate_ok(cur, sig, keys, hardware=not a.allow_software_keys):
                    print("::error::the maintainer keys changed without a rotation signed by a current key")
                    return 1
        raw = open(a.statement, "rb").read()
        sig = open(a.sig, encoding="ascii").read()
        for path in a.files:
            ok, why = relsig.verify_package(path, raw, sig, keys, a.version, hardware=not a.allow_software_keys)
            if not ok:
                print(f"::error::{os.path.basename(path)}: {why}")
                return 1
        print(f"release statement verified for {len(a.files)} file(s)")
        return 0
    if a.cmd == "embed":
        st = json.loads(open(a.statement, "rb").read())
        member = json.dumps({"statement": st, "sig": open(a.sig, encoding="ascii").read()},
                            sort_keys=True).encode()
        with open(a.deb, "rb") as f:
            data = f.read()
        if relsig.deb_member(a.deb, "_arx-release") is not None:
            print("already embedded", file=sys.stderr)
            return 1
        hdr = ("_arx-release".ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8)
               + str(len(member)).ljust(10) + "`\n").encode()
        with open(a.deb, "wb") as f:
            f.write(data + (b"\n" if len(data) % 2 else b"") + hdr + member + (b"\n" if len(member) % 2 else b""))
        return 0
    if a.cmd == "sign-rotation":
        text = open(a.new_file, encoding="ascii").read()
        sys.stdout.buffer.write(relsig.canonical({"ctx": relsig.ROTATION_CTX,
                                                  "sha256": hashlib.sha256(text.encode()).hexdigest()}))
        return 0
    if a.cmd == "tag-message":
        st = open(a.statement, "rb").read().decode("ascii")
        parts = [f"Arx {json.loads(st)['version']}", "", BEGIN, st, END, open(a.sig, encoding="ascii").read().strip()]
        if a.rotation_sig:
            parts += [ROT, open(a.rotation_sig, encoding="ascii").read().strip()]
        print("\n".join(parts))
        return 0
    if a.cmd == "from-tag":
        text = open(a.message, encoding="utf-8", errors="replace").read()
        if BEGIN not in text or END not in text:
            return 1
        st = text.split(BEGIN, 1)[1].split(END, 1)[0].strip()
        rest = text.split(END, 1)[1]
        rot = None
        if ROT in rest:
            rest, rot = rest.split(ROT, 1)
        sig = _ssh_sig(rest)
        if not sig or relsig.parse_statement(st.encode()) is None:
            return 1
        os.makedirs(a.outdir, exist_ok=True)
        open(os.path.join(a.outdir, "release.json"), "wb").write(st.encode())
        open(os.path.join(a.outdir, "release.json.sig"), "w", encoding="ascii").write(sig)
        if rot and _ssh_sig(rot):
            open(os.path.join(a.outdir, "maintainers.allowed.sig"), "w", encoding="ascii").write(_ssh_sig(rot))
        return 0
    if a.cmd == "all-from-tags":
        # N4 (revisión): Pages publica TODAS las declaraciones (deploy-pages sustituye el sitio entero: con solo la de la
        # versión de esta publicación, las de antes daban 404) y el índice firmado dice cuáles hay
        tags = subprocess.run(["git", "tag", "-l", "v*"], capture_output=True, text=True).stdout.split()
        found = []
        os.makedirs(a.outdir, exist_ok=True)
        for tag in sorted(tags):
            if not re.fullmatch(r"v[0-9][0-9A-Za-z.+-]{0,40}", tag):
                continue
            msg = subprocess.run(["git", "for-each-ref", f"refs/tags/{tag}", "--format=%(contents)"],
                                 capture_output=True, text=True).stdout
            if BEGIN not in msg or END not in msg:
                continue
            st = msg.split(BEGIN, 1)[1].split(END, 1)[0].strip()
            rest = msg.split(END, 1)[1].split(ROT, 1)[0]
            sig = _ssh_sig(rest)
            parsed = relsig.parse_statement(st.encode())
            if not sig or parsed is None or parsed[0].get("version") != tag[1:]:
                continue
            open(os.path.join(a.outdir, f"{tag[1:]}.json"), "wb").write(st.encode())
            open(os.path.join(a.outdir, f"{tag[1:]}.json.sig"), "w", encoding="ascii").write(sig)
            found.append(tag[1:])
        print(" ".join(found))
        return 0
    if a.cmd == "previous-tag":
        tags = subprocess.run(["git", "tag", "-l", "v*"], capture_output=True, text=True).stdout.split()
        prev = previous_stable(a.current, tags)
        print(prev or "")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
