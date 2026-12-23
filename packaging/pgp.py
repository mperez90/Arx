#!/usr/bin/env python3
"""Lector OpenPGP mínimo (RFC 4880/9580, llaves v4) para la llave de los repositorios de Arx (revisión 0.1.2, 05-A1/A2).

Solo biblioteca estándar y sin criptografía: lee la ESTRUCTURA de un llavero público (primarias, subclaves, para qué
sirve cada una, cuándo caduca, si está revocada) y calcula huellas. La comprobación criptográfica la hacen gpgv, sqv,
apt, dnf y rpm; esto sirve para lo que ellos no dicen de forma portable:

  dearmor IN.asc OUT.gpg      el llavero binario que apt quiere en Signed-By (también sin gpg en la máquina)
  rpm-key IN OUT.asc          el llavero para rpm/dnf: sin subclaves ni primarias revocadas (rpm 4.16 no las importa)
  show KEYRING                resumen legible: huellas, capacidades y caducidades
  fingerprints KEYRING        las huellas de las primarias, una por línea
  check [--require-modern] KEYRING  la política de la llave (05-A2): primaria solo para certificar y subclave de firma
                              viva; --require-modern (versión estable): sin llave moderna, error (S-N2)
  check-retired [FILE]        retired-keys.txt: huellas de 40 hex que estuvieron en el llavero publicado (S-N3; necesita
                              la historia de git entera)
  ci-signers KEYRING          con el gpg de la CI (GNUPGHOME): quién firma, y que la CI no tenga una primaria moderna
  sync [--check]              la llave de packaging/arx-archive-keyring.asc embebida en install.sh (con arx.__version__
                              como ARX_MIN_VERSION, S-H7) y su huella en el README y los manuales (un solo origen;
                              --check: falla si algo no coincide)

Una llave «moderna» es una primaria que solo certifica (fuera de línea) con subclaves de firma (la CI tiene solo la
subclave). Una llave «heredada» es una primaria que firma y no tiene subclaves: la de antes de la ceremonia, que se
admite en la transición y avisa.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYRING = os.path.join(ROOT, "packaging", "arx-archive-keyring.asc")

MIN_SUBKEY_DAYS = 30          # una subclave de firma que caduca antes avisa en la CI (hay que rotar)

sys.path.insert(0, os.path.join(ROOT, "src"))
from arx.pgpkeys import (  # noqa: E402,F401 - el núcleo vive en el paquete (también lo usa el servicio)
    ALGOS, FLAG_CERTIFY, FLAG_SIGN, REASON_COMPROMISED, REASON_NONE, REASON_RETIRED, REASON_SUPERSEDED, Key, PGPError,
    Sig, Subkey, _crc24, _key_material, armor, dearmor, packets, parse, raw_packets, read_keyring,
    strip_revoked, strip_revoked_subkeys)


# ── política (05-A2) ─────────────────────────────────────────────────────────
def group(fpr: str) -> str:
    """La huella como la escribe gpg: diez grupos de cuatro, con un hueco doble en medio."""
    g = [fpr[i:i + 4] for i in range(0, 40, 4)]
    return " ".join(g[:5]) + "  " + " ".join(g[5:])


def _day(t: int | None) -> str:
    return "never" if t is None else time.strftime("%Y-%m-%d", time.gmtime(t))


def check(keys: list[Key], now: float | None = None, require_modern: bool = False) -> tuple[list[str], list[str]]:
    """(errores, avisos). Error: lo que dejaría a los clientes sin poder verificar o a la llave sin sus garantías.
    `require_modern`: lo de una versión estable (S-N2/O-N4): sin llave moderna, la ceremonia no se ha hecho, y una
    versión que la instale con solo la heredada dejaría fuera a los clientes dnf en el cambio de llave."""
    now = time.time() if now is None else now
    errors, warnings = [], []
    if not any(k.modern() or k.legacy() for k in keys):
        errors.append("no key in the keyring can sign")
    if require_modern and not any(k.modern() and not k.revoked for k in keys):
        errors.append("no modern key in the published keyring: run the key ceremony before tagging a stable release "
                      "(DevelopDocs/coord/0.1.2-ceremonia-llave.md)")
    for k in keys:
        name = k.keyid
        if k.algo == "rsa" and k.bits < 3072:
            errors.append(f"{name}: RSA {k.bits} bits (sqv in Debian 13 and later rejects < 2048, and 3072 is the floor)")
        if k.revoked:
            warnings.append(f"{name}: revoked (it is kept so that clients learn the revocation)")
            continue
        if k.expires is not None and k.expires <= now:
            errors.append(f"{name}: primary key expired on {_day(k.expires)}")
        if k.legacy():
            warnings.append(f"{name}: legacy key (a primary that signs, no subkeys): allowed during the transition only")
            continue
        if k.can_sign():
            errors.append(f"{name}: the primary key can sign and has subkeys: it must only certify (it lives offline)")
        live = [s for s in k.subkeys if s.can_sign() and s.alive(now)]
        if not live:
            errors.append(f"{name}: no live signing subkey")
        elif max((s.expires or float("inf")) for s in live) - now < MIN_SUBKEY_DAYS * 86400:
            warnings.append(f"{name}: every signing subkey expires within {MIN_SUBKEY_DAYS} days: rotate")
    return errors, warnings


def describe(keys: list[Key]) -> str:
    out = []
    for k in keys:
        caps = "".join(c for c, f in (("C", FLAG_CERTIFY), ("S", FLAG_SIGN)) if k.flags & f)
        kind = "modern" if k.modern() else "legacy" if k.legacy() else "other"
        out.append(f"pub  {k.algo}{k.bits or ''} [{caps}] created {_day(k.created)} expires {_day(k.expires)}"
                   f"{' REVOKED' if k.revoked else ''} ({kind})\n     {group(k.fpr)}")
        out += [f"uid  {u}" for u in k.uids]
        for s in k.subkeys:
            caps = "".join(c for c, f in (("C", FLAG_CERTIFY), ("S", FLAG_SIGN)) if s.flags & f) or "-"
            out.append(f"sub  {s.algo}{s.bits or ''} [{caps}] created {_day(s.created)} expires {_day(s.expires)}"
                       f"{(' REVOKED (reason %s)' % s.revoked_reason) if s.revoked else ''}\n     {group(s.fpr)}")
    return "\n".join(out)


# ── la CI: quién firma ───────────────────────────────────────────────────────
def ci_signers(keys: list[Key], colons: str, now: float | None = None) -> tuple[list[str], list[str], list[str]]:
    """De `gpg --with-colons --list-secret-keys` (la CI) y del llavero publicado: (firmantes con «!», errores, avisos).

    El primer firmante es el que firma lo que solo admite una firma (el .rpm, repomd.xml, SHA256SUMS): la subclave de
    la llave moderna. Lo que admite varias (el Release de APT) lo firman todos: así un cliente que solo tiene la llave
    heredada sigue verificando durante la transición. Una primaria moderna con su secreto en la CI es un error: es
    justo lo que 05-A2 saca de GitHub."""
    now = time.time() if now is None else now
    published = {k.fpr: k for k in keys}
    signers_modern, signers_legacy, errors, warnings = [], [], [], []
    cur = None
    secret_subs: dict[str, set[str]] = {}
    stub: dict[str, bool] = {}
    pending = None
    for line in colons.splitlines():
        f = line.split(":")
        if f[0] in ("sec", "ssb"):
            pending = f
        elif f[0] == "fpr" and pending is not None:
            fpr = f[9].upper()
            if pending[0] == "sec":
                cur = fpr
                stub[cur] = len(pending) > 14 and pending[14].startswith("#")
                secret_subs[cur] = set()
            elif cur is not None and not (len(pending) > 14 and pending[14].startswith("#")):
                secret_subs[cur].add(fpr)
            pending = None
    if not secret_subs:
        errors.append("no secret key in this gpg")
    for fpr, subs in secret_subs.items():
        k = published.get(fpr)
        if k is None:
            errors.append(f"the CI holds a key that is not the published one: {fpr}")
            continue
        if k.revoked or (k.expires is not None and k.expires <= now):
            errors.append(f"{k.keyid}: revoked or expired")
            continue
        if k.legacy():
            if stub[fpr]:
                errors.append(f"{k.keyid}: legacy key without its secret")
                continue
            warnings.append(f"{k.keyid}: legacy key still signing (transition, 05-A2)")
            signers_legacy.append(fpr + "!")
            continue
        if not stub[fpr]:
            errors.append(f"{k.keyid}: the CI holds the secret PRIMARY key: it must hold only the signing subkey "
                          "(tools/repo-key/repo-key.sh export-ci)")
            continue
        usable = [s for s in k.subkeys if s.fpr in subs and s.can_sign() and s.alive(now)]
        if not usable:
            errors.append(f"{k.keyid}: the CI has no live signing subkey of this key")
            continue
        best = max(usable, key=lambda s: s.created)
        if best.expires is not None and best.expires - now < MIN_SUBKEY_DAYS * 86400:
            warnings.append(f"{k.keyid}: the CI signing subkey expires on {_day(best.expires)}: rotate it")
        signers_modern.append(best.fpr + "!")
    return signers_modern + signers_legacy, errors, warnings


def _gpg_colons() -> str:
    r = subprocess.run(["gpg", "--batch", "--with-colons", "--list-secret-keys"], capture_output=True, text=True,
                       timeout=60)
    return r.stdout


# ── un solo origen: install.sh, README y manuales ───────────────────────────
BEGIN_KEY, END_KEY = "cat <<'ARX_KEY'\n", "\nARX_KEY\n"
BEGIN_RPM_KEY, END_RPM_KEY = "cat <<'ARX_RPM_KEY'\n", "\nARX_RPM_KEY\n"
FPR_LINE = re.compile(r"^(# Arx signing key: ).*$", re.M)
FPRS_LINE = re.compile(r'^ARX_KEY_FPRS=".*"$', re.M)
DOC_MARK = re.compile(r"(<!-- arx-key -->)(.*?)(<!-- /arx-key -->)", re.S)


def armored_keyring_text(path: str = KEYRING) -> str:
    with open(path, encoding="ascii") as f:
        text = f.read().strip()
    if not text.startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----"):
        raise PGPError(f"{path} must be an armored public key block")
    return text


def fingerprints_text(keys: list[Key]) -> str:
    return "; ".join(group(k.fpr) for k in keys if not k.revoked)


def _replace_block(script: str, begin: str, end: str, content: str) -> str:
    if script.count(begin) != 1 or end not in script.split(begin, 1)[1]:
        raise PGPError(f"install.sh has no single {begin.strip()} block")
    head, rest = script.split(begin, 1)
    return head + begin + content + end + rest.split(end, 1)[1]


def embed(script: str, armored: str, keys: list[Key]) -> str:
    """El llavero, literal, dentro de install.sh: entero para apt, gpgv y sqv (ARX_KEY, con sus revocaciones) y sin las
    subclaves revocadas para rpm (ARX_RPM_KEY, S-H5); las huellas de las primarias que valen (ARX_KEY_FPRS: gpgv da
    por buena cualquier llave del llavero, S-H1) y la huella para quien lee el script."""
    out = _replace_block(script, BEGIN_KEY, END_KEY, armored)
    out = _replace_block(out, BEGIN_RPM_KEY, END_RPM_KEY, armor(strip_revoked(dearmor(armored))))
    if not FPR_LINE.search(out) or not FPRS_LINE.search(out):
        raise PGPError("install.sh has no '# Arx signing key: ' or 'ARX_KEY_FPRS=' line")
    out = FPRS_LINE.sub(lambda m: 'ARX_KEY_FPRS="' + " ".join(k.fpr for k in keys if not k.revoked) + '"', out)
    return FPR_LINE.sub(lambda m: m.group(1) + fingerprints_text(keys), out)


def doc_fingerprints(keys: list[Key]) -> str:
    """Las primarias y, de cada una, sus subclaves de firma no revocadas: dnf4 (EL9, AL2023) enseña al importar la huella
    de la primera subclave de firma, no la de la primaria (revisión 0.1.2, S-H6 y O-H11)."""
    out = []
    for k in keys:
        if k.revoked:
            continue
        out.append(f"`{group(k.fpr)}`")
        out += [f"signing subkey `{group(s.fpr)}`" for s in k.subkeys if s.can_sign() and not s.revoked]
    return "<br>".join(out)


# ── las llaves retiradas (S-N3) ──────────────────────────────────────────────
RETIRED_KEYS = os.path.join(ROOT, "packaging", "retired-keys.txt")


def keyring_history(root: str = ROOT) -> set[str]:
    """Las huellas de primaria que ha tenido packaging/arx-archive-keyring.asc en toda la historia de git (y ahora)."""
    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", root, *args], capture_output=True, text=True, check=True).stdout
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        raise PGPError("a shallow clone has no history of the keyring: check out with fetch-depth: 0")
    rel = "packaging/arx-archive-keyring.asc"
    texts = [git("show", f"{c}:{rel}") for c in git("log", "--format=%H", "--", rel).split()]
    try:
        with open(os.path.join(root, rel), encoding="utf-8") as f:
            texts.append(f.read())
    except OSError:
        pass
    found = set()
    for text in texts:
        try:
            found |= {k.fpr for k in parse(dearmor(text))}
        except PGPError:
            continue
    return found


def check_retired(path: str, history: set[str]) -> list[str]:
    """Errores de retired-keys.txt: cada línea (sin comentario), una huella de 40 hex que estuvo en el llavero publicado.
    El servicio quita esas llaves de la base de rpm como root: una línea equivocada no puede llegar a un paquete."""
    errors = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            value = line.split("#", 1)[0].strip()
            if not value:
                continue
            fpr = value.upper()
            if not re.fullmatch(r"[0-9A-F]{40}", fpr):
                errors.append(f"{os.path.basename(path)}:{n}: not a 40-hex fingerprint: {value}")
            elif fpr not in history:
                errors.append(f"{os.path.basename(path)}:{n}: {fpr} was never in packaging/arx-archive-keyring.asc")
    return errors


MIN_VERSION_LINE = re.compile(r'(?m)^ARX_MIN_VERSION="[^"\n]*"$')


def _min_version(text: str, root: str) -> str:
    """S-H7: install.sh lleva su propia versión (arx.__version__) como mínimo de lo que instala."""
    with open(os.path.join(root, "src", "arx", "__init__.py"), encoding="utf-8") as f:
        m = re.search(r'(?m)^__version__ = "([^"]+)"$', f.read())
    if not m or not MIN_VERSION_LINE.search(text):
        raise PGPError("no __version__ in src/arx/__init__.py or no ARX_MIN_VERSION= line in install.sh")
    return MIN_VERSION_LINE.sub(f'ARX_MIN_VERSION="{m.group(1)}"', text)


def sync(check_only: bool = False, root: str = ROOT) -> list[str]:
    """Pone la llave publicada en install.sh (y su versión, S-H7) y su huella en README y manuales. Devuelve lo que
    cambió (o cambiaría)."""
    armored = armored_keyring_text(os.path.join(root, "packaging", "arx-archive-keyring.asc"))
    keys = parse(dearmor(armored))
    changed = []
    targets = {"packaging/install.sh": lambda t: _min_version(embed(t, armored, keys), root),
               "src/arx/archivekeys.py": lambda t: _archivekeys(t, keys, root)}
    for doc in ("README.md", "docs/manual.md", "docs/manual.es.md"):
        targets[doc] = lambda t, d=doc: _doc(t, keys, d)
    for rel, fn in targets.items():
        path = os.path.join(root, rel)
        with open(path, encoding="utf-8") as f:
            before = f.read()
        after = fn(before)
        if after != before:
            changed.append(rel)
            if not check_only:
                with open(path + ".tmp", "w", encoding="utf-8") as f:
                    f.write(after)
                os.chmod(path + ".tmp", os.stat(path).st_mode & 0o777)
                os.replace(path + ".tmp", path)
    return changed


ARXKEYS_MARK = re.compile(r"(# </?arx-keys>[^\n]*\n(?:#[^\n]*\n)*ARX: dict\[str, str\] = \{\n)(.*?)(\}\n# </arx-keys>)", re.S)


def _archivekeys(text: str, keys: list[Key], root: str = ROOT) -> str:
    """La lista ARX de src/arx/archivekeys.py: las primarias publicadas, sin revocar y sin las de retired-keys.txt
    (pkgseal las cuenta como oficiales: van dentro del paquete firmado de Arx)."""
    if not ARXKEYS_MARK.search(text):
        raise PGPError("src/arx/archivekeys.py has no # <arx-keys> … # </arx-keys> block")
    retired = set()
    try:
        with open(os.path.join(root, "packaging", "retired-keys.txt"), encoding="utf-8") as f:
            retired = {ln.split("#", 1)[0].strip().upper() for ln in f if ln.split("#", 1)[0].strip()}
    except OSError:
        pass
    body = "".join(f'    "{k.fpr}": "Arx archive key",\n' for k in keys if not k.revoked and k.fpr not in retired)
    return ARXKEYS_MARK.sub(lambda m: m.group(1) + body + m.group(3), text)


def _doc(text: str, keys: list[Key], name: str) -> str:
    if not DOC_MARK.search(text):
        raise PGPError(f"{name} has no <!-- arx-key --> … <!-- /arx-key --> mark")
    return DOC_MARK.sub(lambda m: m.group(1) + doc_fingerprints(keys) + m.group(3), text)


# ── órdenes ──────────────────────────────────────────────────────────────────
def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    cmd, args = argv[0], argv[1:]
    try:
        if cmd == "dearmor" and len(args) == 2:
            data = read_keyring(args[0])
            parse(data)                               # que sea un llavero de verdad antes de escribirlo
            with open(args[1] + ".tmp", "wb") as f:
                f.write(data)
            os.chmod(args[1] + ".tmp", 0o644)
            os.replace(args[1] + ".tmp", args[1])
            return 0
        if cmd == "rpm-key" and len(args) == 2:      # el llavero para rpm: sin nada revocado, armado
            text = armor(strip_revoked(read_keyring(args[0]))) + "\n"
            with open(args[1] + ".tmp", "w", encoding="ascii") as f:
                f.write(text)
            os.chmod(args[1] + ".tmp", 0o644)
            os.replace(args[1] + ".tmp", args[1])
            return 0
        if cmd == "show" and len(args) == 1:
            print(describe(parse(read_keyring(args[0]))))
            return 0
        if cmd == "fingerprints" and len(args) == 1:
            print("\n".join(k.fpr for k in parse(read_keyring(args[0])) if not k.revoked))
            return 0
        if cmd == "check" and (len(args) == 1 or (len(args) == 2 and args[0] == "--require-modern")):
            errors, warnings = check(parse(read_keyring(args[-1])), require_modern=len(args) == 2)
            for w in warnings:
                print(f"warning: {w}")
            for e in errors:
                print(f"error: {e}")
            return 1 if errors else 0
        if cmd == "ci-signers" and len(args) == 1:
            keys = parse(read_keyring(args[0]))
            signers, errors, warnings = ci_signers(keys, _gpg_colons())
            for w in warnings:
                print(f"::warning::{w}", file=sys.stderr)
            for e in errors:
                print(f"::error::{e}", file=sys.stderr)
            if errors:
                return 1
            primaries = {s.fpr: k.fpr for k in keys for s in k.subkeys}
            owners = []
            for s in signers:
                p = primaries.get(s.rstrip("!"), s.rstrip("!"))
                if p not in owners:
                    owners.append(p)
            print("ARX_REPO_KEY=" + " ".join(signers))
            print("ARX_REPO_SIGNED_BY=" + ", ".join(owners))
            return 0
        if cmd == "check-retired" and len(args) <= 1:
            errors = check_retired(args[0] if args else RETIRED_KEYS, keyring_history())
            for e in errors:
                print(f"error: {e}")
            return 1 if errors else 0
        if cmd == "sync" and len(args) <= 1 and args in ([], ["--check"]):
            changed = sync(check_only=bool(args))
            for c in changed:
                print(("out of sync: " if args else "updated: ") + c)
            return 1 if (args and changed) else 0
    except (OSError, PGPError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
