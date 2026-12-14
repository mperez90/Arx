#!/usr/bin/env python3
"""Lector OpenPGP mínimo (RFC 4880/9580, llaves v4) para la llave de los repositorios de Arx (revisión 0.1.2, 05-A1/A2).

Solo biblioteca estándar y sin criptografía: lee la ESTRUCTURA de un llavero público (primarias, subclaves, para qué
sirve cada una, cuándo caduca, si está revocada) y calcula huellas. La comprobación criptográfica la hacen gpgv, sqv,
apt, dnf y rpm; esto sirve para lo que ellos no dicen de forma portable:

  dearmor IN.asc OUT.gpg      el llavero binario que apt quiere en Signed-By (también sin gpg en la máquina)
  rpm-key IN OUT.asc          el llavero para rpm/dnf: sin las subclaves revocadas (rpm 4.16 no importa una revocada)
  show KEYRING                resumen legible: huellas, capacidades y caducidades
  fingerprints KEYRING        las huellas de las primarias, una por línea
  check KEYRING               la política de la llave (05-A2): primaria solo para certificar y subclave de firma viva
  ci-signers KEYRING          con el gpg de la CI (GNUPGHOME): quién firma, y que la CI no tenga una primaria moderna
  sync [--check]              la llave de packaging/arx-archive-keyring.asc, embebida en install.sh y su huella en el
                              README y los manuales (un solo origen; --check: falla si algo no coincide)

Una llave «moderna» es una primaria que solo certifica (fuera de línea) con subclaves de firma (la CI tiene solo la
subclave). Una llave «heredada» es una primaria que firma y no tiene subclaves: la de antes de la ceremonia, que se
admite en la transición y avisa.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYRING = os.path.join(ROOT, "packaging", "arx-archive-keyring.asc")

FLAG_CERTIFY, FLAG_SIGN = 0x01, 0x02
# Motivos de revocación en el paquete (RFC 4880 §5.2.3.23). OJO: el menú de `gpg --edit-key … revkey` los numera de otra
# forma («1 = Key has been compromised» escribe el código 2). Solo «comprometida» invalida también las firmas fechadas
# antes de la revocación en sqv y rpm 6 (revisión 0.1.2, S-H2); con «sustituida», una firma antedatada sigue valiendo.
REASON_NONE, REASON_SUPERSEDED, REASON_COMPROMISED, REASON_RETIRED = 0, 1, 2, 3
ALGOS = {1: "rsa", 2: "rsa", 3: "rsa", 16: "elgamal", 17: "dsa", 18: "ecdh", 19: "ecdsa", 22: "eddsa", 25: "x25519",
         27: "ed25519", 28: "x448", 29: "ed448"}
MIN_SUBKEY_DAYS = 30          # una subclave de firma que caduca antes avisa en la CI (hay que rotar)


class PGPError(ValueError):
    pass


# ── armadura ────────────────────────────────────────────────────────────────
def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def dearmor(text: str) -> bytes:
    """Todos los bloques «PGP PUBLIC KEY BLOCK» del texto, unidos (un llavero binario). Comprueba el CRC si lo hay."""
    out = b""
    blocks = re.findall(r"-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)-----END PGP PUBLIC KEY BLOCK-----",
                        text, re.S)
    if not blocks:
        raise PGPError("no PGP PUBLIC KEY BLOCK")
    for block in blocks:
        lines = block.replace("\r", "").split("\n")
        # cabeceras (Comment: …) hasta la primera línea en blanco
        if "" in lines and any(":" in ln for ln in lines[: lines.index("")]):
            lines = lines[lines.index("") + 1:]
        body, crc = [], None
        for ln in lines:
            ln = ln.strip()
            if not ln:
                continue
            if ln.startswith("=") and len(ln) == 5:
                crc = ln[1:]
            else:
                body.append(ln)
        data = base64.b64decode("".join(body), validate=True)
        if crc is not None and base64.b64decode(crc) != _crc24(data).to_bytes(3, "big"):
            raise PGPError("armor checksum mismatch")
        out += data
    return out


def read_keyring(path: str) -> bytes:
    with open(path, "rb") as f:
        raw = f.read()
    if raw.lstrip().startswith(b"-----BEGIN"):
        return dearmor(raw.decode("ascii"))
    return raw


# ── paquetes ────────────────────────────────────────────────────────────────
def packets(data: bytes):
    """(tag, cuerpo) de cada paquete; formato antiguo y nuevo (las llaves no usan longitudes parciales)."""
    for tag, body, _raw in raw_packets(data):
        yield tag, body


def raw_packets(data: bytes):
    """(tag, cuerpo, bytes del paquete entero)."""
    i = 0
    while i < len(data):
        start = i
        h = data[i]
        if not h & 0x80:
            raise PGPError(f"not an OpenPGP packet at byte {i}")
        if h & 0x40:                                   # formato nuevo
            tag = h & 0x3F
            o = data[i + 1]
            if o < 192:
                n, i = o, i + 2
            elif o < 224:
                n, i = ((o - 192) << 8) + data[i + 2] + 192, i + 3
            elif o == 255:
                n, i = int.from_bytes(data[i + 2:i + 6], "big"), i + 6
            else:
                raise PGPError("partial body length in a key")
        else:                                          # formato antiguo
            tag, lt = (h >> 2) & 0x0F, h & 0x03
            if lt == 3:
                raise PGPError("indeterminate length in a key")
            size = (1, 2, 4)[lt]
            n, i = int.from_bytes(data[i + 1:i + 1 + size], "big"), i + 1 + size
        if i + n > len(data):
            raise PGPError("truncated packet")
        yield tag, data[i:i + n], data[start:i + n]
        i += n


def _mpi_bits(body: bytes, off: int) -> int:
    return int.from_bytes(body[off:off + 2], "big")


@dataclass
class Sig:
    type: int
    reason: int | None = None            # motivo de revocación (subpaquete 29), código OpenPGP: ver REASON_*
    created: int = 0
    flags: int | None = None
    expires_after: int | None = None     # segundos desde la creación de la llave
    issuer: str = ""                     # huella o id de quien firma (en mayúsculas)


@dataclass
class Subkey:
    fpr: str
    algo: str
    bits: int
    created: int
    flags: int = 0
    expires: int | None = None           # momento absoluto, o None si no caduca
    revoked: bool = False
    revoked_reason: int | None = None    # código OpenPGP (RFC 4880 §5.2.3.23): REASON_COMPROMISED = 2 es la «dura»

    def can_sign(self) -> bool:
        return bool(self.flags & FLAG_SIGN)

    def alive(self, now: float) -> bool:
        return not self.revoked and (self.expires is None or self.expires > now)


@dataclass
class Key(Subkey):
    uids: list[str] = field(default_factory=list)
    subkeys: list[Subkey] = field(default_factory=list)

    @property
    def keyid(self) -> str:
        return self.fpr[-16:]

    def modern(self) -> bool:
        """Primaria que solo certifica, con subclaves de firma: la de después de la ceremonia (05-A2)."""
        return not self.can_sign() and any(s.can_sign() for s in self.subkeys)

    def legacy(self) -> bool:
        return self.can_sign() and not self.subkeys


def _key_material(body: bytes) -> tuple[str, int, int, str]:
    if body[0] != 4:
        raise PGPError(f"key version {body[0]} (only v4 is supported here)")
    created = int.from_bytes(body[1:5], "big")
    algo = ALGOS.get(body[5], str(body[5]))
    bits = _mpi_bits(body, 6) if body[5] in (1, 2, 3) else 0
    fpr = hashlib.sha1(b"\x99" + len(body).to_bytes(2, "big") + body).hexdigest().upper()
    return fpr, created, bits, algo


def _subpackets(data: bytes):
    i = 0
    while i < len(data):
        o = data[i]
        if o < 192:
            n, i = o, i + 1
        elif o < 255:
            n, i = ((o - 192) << 8) + data[i + 1] + 192, i + 2
        else:
            n, i = int.from_bytes(data[i + 1:i + 5], "big"), i + 5
        yield data[i] & 0x7F, data[i + 1:i + n]
        i += n


def _signature(body: bytes) -> Sig | None:
    if body[0] != 4:
        return None
    sig = Sig(type=body[1])
    hlen = int.from_bytes(body[4:6], "big")
    hashed = body[6:6 + hlen]
    ulen = int.from_bytes(body[6 + hlen:8 + hlen], "big")
    unhashed = body[8 + hlen:8 + hlen + ulen]
    for area, trusted in ((hashed, True), (unhashed, False)):
        for t, v in _subpackets(area):
            if t == 2 and trusted:
                sig.created = int.from_bytes(v, "big")
            elif t == 9 and trusted:
                sig.expires_after = int.from_bytes(v, "big")
            elif t == 27 and trusted and v:
                sig.flags = v[0]
            elif t == 29 and trusted and v:
                sig.reason = v[0]
            elif t == 33 and len(v) == 21:
                sig.issuer = v[1:].hex().upper()
            elif t == 16 and not sig.issuer:
                sig.issuer = v.hex().upper()
    return sig


def _by(sig: Sig, primary: str) -> bool:
    return bool(sig.issuer) and primary.endswith(sig.issuer)


def parse(data: bytes) -> list[Key]:
    keys: list[Key] = []
    cur: Key | None = None
    sub: Subkey | None = None
    uid_sigs: list[Sig] = []
    sub_sigs: dict[str, list[Sig]] = {}

    def close():
        if cur is None:
            return
        # capacidades y caducidad de la primaria: su autofirma de identidad más reciente
        best = max((s for s in uid_sigs if _by(s, cur.fpr)), key=lambda s: s.created, default=None)
        if best is not None:
            cur.flags = best.flags if best.flags is not None else FLAG_CERTIFY | FLAG_SIGN
            if best.expires_after:
                cur.expires = cur.created + best.expires_after
        for s in cur.subkeys:
            binds = [g for g in sub_sigs.get(s.fpr, []) if _by(g, cur.fpr) and g.type == 0x18]
            last = max(binds, key=lambda g: g.created, default=None)
            if last is not None:
                s.flags = last.flags or 0
                s.expires = s.created + last.expires_after if last.expires_after else None
            revs = [g for g in sub_sigs.get(s.fpr, []) if _by(g, cur.fpr) and g.type == 0x28]
            s.revoked = bool(revs)
            if revs:
                s.revoked_reason = max(revs, key=lambda g: g.created).reason
        keys.append(cur)

    for tag, body in packets(data):
        if tag == 6:                                   # primaria
            close()
            fpr, created, bits, algo = _key_material(body)
            cur, sub, uid_sigs, sub_sigs = Key(fpr, algo, bits, created), None, [], {}
        elif cur is None:
            raise PGPError("packet before a public key")
        elif tag == 14:                                # subclave
            fpr, created, bits, algo = _key_material(body)
            sub = Subkey(fpr, algo, bits, created)
            cur.subkeys.append(sub)
        elif tag == 13:
            cur.uids.append(body.decode("utf-8", "replace"))
        elif tag == 2:
            sig = _signature(body)
            if sig is None:
                continue
            if sig.type == 0x20 and _by(sig, cur.fpr):
                cur.revoked = True
            elif sub is not None:
                sub_sigs.setdefault(sub.fpr, []).append(sig)
            elif 0x10 <= sig.type <= 0x13 or sig.type == 0x1F:
                uid_sigs.append(sig)
    close()
    if not keys:
        raise PGPError("no public key")
    return keys


def strip_revoked_subkeys(data: bytes) -> bytes:
    """El llavero sin las subclaves revocadas (ni sus firmas). Para rpm: rpm 4.16 no importa una llave con una subclave
    revocada («key 1 import failed», revisión 0.1.2 S-H5) y tampoco aprendería la revocación; apt, gpgv y sqv sí, así
    que el llavero de APT la conserva."""
    revoked = {s.fpr for k in parse(data) for s in k.subkeys if s.revoked}
    out, skip = [], False
    for tag, body, raw in raw_packets(data):
        if tag == 6:
            skip = False
        elif tag == 14:
            skip = _key_material(body)[0] in revoked
        if not skip:
            out.append(raw)
    return b"".join(out)


def armor(data: bytes) -> str:
    """Un bloque «PGP PUBLIC KEY BLOCK» (RFC 4880 §6.2) con su suma CRC-24."""
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    crc = base64.b64encode(_crc24(data).to_bytes(3, "big")).decode("ascii")
    return "\n".join(["-----BEGIN PGP PUBLIC KEY BLOCK-----", "", *lines, "=" + crc,
                      "-----END PGP PUBLIC KEY BLOCK-----"])


# ── política (05-A2) ─────────────────────────────────────────────────────────
def group(fpr: str) -> str:
    """La huella como la escribe gpg: diez grupos de cuatro, con un hueco doble en medio."""
    g = [fpr[i:i + 4] for i in range(0, 40, 4)]
    return " ".join(g[:5]) + "  " + " ".join(g[5:])


def _day(t: int | None) -> str:
    return "never" if t is None else time.strftime("%Y-%m-%d", time.gmtime(t))


def check(keys: list[Key], now: float | None = None) -> tuple[list[str], list[str]]:
    """(errores, avisos). Error: lo que dejaría a los clientes sin poder verificar o a la llave sin sus garantías."""
    now = time.time() if now is None else now
    errors, warnings = [], []
    if not any(k.modern() or k.legacy() for k in keys):
        errors.append("no key in the keyring can sign")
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
    out = _replace_block(out, BEGIN_RPM_KEY, END_RPM_KEY, armor(strip_revoked_subkeys(dearmor(armored))))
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


def sync(check_only: bool = False, root: str = ROOT) -> list[str]:
    """Pone la llave publicada en install.sh y su huella en README y manuales. Devuelve lo que cambió (o cambiaría)."""
    armored = armored_keyring_text(os.path.join(root, "packaging", "arx-archive-keyring.asc"))
    keys = parse(dearmor(armored))
    changed = []
    targets = {"packaging/install.sh": lambda t: embed(t, armored, keys)}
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
        if cmd == "rpm-key" and len(args) == 2:      # el llavero para rpm: sin subclaves revocadas, armado
            text = armor(strip_revoked_subkeys(read_keyring(args[0]))) + "\n"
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
        if cmd == "check" and len(args) == 1:
            errors, warnings = check(parse(read_keyring(args[0])))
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
