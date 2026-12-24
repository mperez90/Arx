"""Arx · repokeys: las llaves de los repositorios de Arx en este servidor (revisión 0.1.2, S-H4, S-H5, S-H8, O-H3).

dnf y rpm (EL9, EL10, Amazon Linux 2023): rpm 4.16 y 4.19 no aprenden una subclave nueva ni una revocación de una llave
ya importada (la reimportación «funciona» y no cambia nada: comprobado), y el %post del paquete no puede tocar la base
de rpm, que está bloqueada durante la transacción. Lo hace el servicio, con el fichero que trae el paquete
(/usr/lib/arx/keys/RPM-GPG-KEY-arx, sin las subclaves revocadas) como verdad:
  · si la llave de Arx que tiene la base de rpm no tiene exactamente sus subclaves (le falta una o le sobra una que el
    paquete ya no trae porque se revocó), se quita y se vuelve a importar;
  · una llave retirada de Arx (lista del paquete: retired-fingerprints) se quita de la base de rpm;
  · si algo cambió, se vacía la caché de dnf del repositorio de Arx: repo_gpgcheck guarda allí su propio llavero, y con
    él dnf seguía comprobando repomd.xml con la llave de antes («Bad GPG signature», revisión O-H1).
Solo se tocan llaves cuyas primarias son de Arx (las del fichero del paquete o las retiradas); ninguna de otro.

apt: el llavero de /usr/share/keyrings lo renueva el postinst del paquete. Aquí solo se comprueba (arx doctor): un
llavero que no es el del paquete no verá la llave nueva cuando la de antes se retire (O-H3).
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import time

from arx import runcmd
from arx.i18n import tr

PKG_KEYS = "/usr/lib/arx/keys"
RPM_KEY = PKG_KEYS + "/RPM-GPG-KEY-arx"
APT_PKG_KEYRING = PKG_KEYS + "/arx-archive-keyring.gpg"
RETIRED = PKG_KEYS + "/retired-fingerprints"
APT_KEYRING = "/usr/share/keyrings/arx-archive-keyring.gpg"
DNF_KEYFILE = "/etc/pki/rpm-gpg/RPM-GPG-KEY-arx"
DNF_REPOFILE = "/etc/yum.repos.d/arx.repo"
DNF_CACHES = ("/var/cache/dnf", "/var/cache/libdnf5")
EVERY_S = 6 * 3600
_END = "@@ARX-KEY-END@@"
_last = [0.0]


def _pgp():
    from arx import pgpkeys
    return pgpkeys


def retired(path: str = RETIRED) -> set[str]:
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            return {ln.split("#", 1)[0].strip().upper() for ln in f if ln.split("#", 1)[0].strip()}
    except (OSError, UnicodeDecodeError):
        return set()


def wanted(path: str = RPM_KEY) -> dict:
    """{huella de la primaria: llave} del fichero del paquete, o {} si no está o no se entiende."""
    pg = _pgp()
    try:
        return {k.fpr: k for k in pg.parse(pg.read_keyring(path))}
    except (OSError, pg.PGPError, ValueError, IndexError):
        return {}


def imported(run=runcmd.run) -> list[tuple[str, object]]:
    """[(nombre del paquete gpg-pubkey, llave)] de la base de rpm: la descripción guarda la llave armada importada. Cada
    llave lleva en `material` sus bytes (binarios): pkgseal guarda una copia de la que fija (rev-pkgtofu2, N2)."""
    pg = _pgp()
    try:
        r = run(["rpm", "-q", "gpg-pubkey", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}\n%{DESCRIPTION}\n" + _END + "\n"],
                capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for block in (r.stdout or "").split(_END + "\n"):
        head, _, body = block.strip("\n").partition("\n")
        if "BEGIN PGP PUBLIC KEY BLOCK" not in body:
            continue
        try:
            raw = pg.dearmor(body)
            keys = pg.parse(raw)
        except (pg.PGPError, ValueError, IndexError):
            continue
        keys[0].material = raw
        out.append((head.strip(), keys[0]))
    return out


def _is_arx(k) -> bool:
    """Una llave de los repositorios de Arx: sus UID empiezan por «Arx » (la heredada y las de repo-key.sh)."""
    return any(u.startswith("Arx ") for u in k.uids)


def plan(want: dict, have: list, gone: set) -> tuple[list, bool]:
    """(qué quitar de la base de rpm, si hay que importar el fichero del paquete). Puro: lo prueba la suite.
    Una huella de retired-fingerprints solo se quita si esa gpg-pubkey es de Arx (S-N3: una línea equivocada no puede
    llevarse la llave de otro proveedor), y nunca una gpg-pubkey cuyo nombre no sea único (S-N4: `rpm -e` se llevaría
    las dos)."""
    count: dict[str, int] = {}
    for nvr, _ in have:
        count[nvr] = count.get(nvr, 0) + 1
    erase, reimport = [], False
    for nvr, k in have:
        if count[nvr] != 1:
            continue
        if k.fpr in want:
            need = {s.fpr for s in want[k.fpr].subkeys}
            if {s.fpr for s in k.subkeys} != need:
                erase.append((nvr, k.fpr))
                reimport = True
        elif k.fpr in gone and _is_arx(k):
            erase.append((nvr, k.fpr))
    return erase, reimport


def _erase(nvr: str, fpr: str, run) -> bool:
    """Quita una llave de la base de rpm, siempre por su huella entera o por el nombre exacto de su paquete, nunca por el
    id corto (S-N4: en rpm 4.19, `rpmkeys --delete` toma el id corto y se llevaría otra llave con el mismo). rpm 6 borra
    por huella (y avisa de que borrar gpg-pubkey está obsoleto); rpm 4.19 no la acepta y rpm 4.16 no tiene --delete:
    `rpm -e` del paquete gpg-pubkey exacto, que plan() ya comprobó que es único y de esa huella."""
    try:
        helptext = run(["rpmkeys", "--help"], capture_output=True, text=True, timeout=15).stdout or ""
        if "--delete" in helptext and \
                run(["rpmkeys", "--delete", fpr.lower()], capture_output=True, text=True, timeout=60).returncode == 0:
            return True
        return run(["rpm", "-e", nvr], capture_output=True, text=True, timeout=60).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def clear_dnf_caches(roots=DNF_CACHES) -> list[str]:
    """La caché del repositorio «arx» (dnf 4: /var/cache/dnf/arx-<hash>; dnf 5: /var/cache/libdnf5/arx-<hash>)."""
    gone = []
    for root in roots:
        for d in glob.glob(os.path.join(root, "arx-*")):
            if os.path.isdir(d) and not os.path.islink(d):
                shutil.rmtree(d, ignore_errors=True)
                gone.append(d)
    return gone


def upkeep(run=runcmd.run, record=None, rpm_key: str = RPM_KEY, retired_path: str = RETIRED,
           caches=DNF_CACHES, which=None) -> list[str]:
    """Pone la base de rpm de acuerdo con las llaves que trae el paquete. Devuelve lo que hizo."""
    which = which or runcmd.tool   # rpm, el de las carpetas del sistema: el mismo que se lanza
    if not os.path.isfile(rpm_key) or not which("rpm"):
        return []
    want = wanted(rpm_key)
    if not want:
        return []
    # 0.1.2 · lim-confianza (L3-4): rpm 4.x no mira la caducidad: en
    # su base solo quedan las subclaves vivas a la hora de CONFIANZA (trusttime: nunca antes de lo firmado ya visto)
    from arx.modules import trusttime
    pg = _pgp()
    now_t = trusttime.now()
    try:
        alive_blob = pg.strip_dead(pg.read_keyring(rpm_key), now_t)
        import dataclasses
        expired = any(not sk.alive(now_t) for k in want.values() for sk in k.subkeys)
        want = {fpr: dataclasses.replace(k, subkeys=[sk for sk in k.subkeys if sk.alive(now_t)])
                for fpr, k in want.items()}
    except (OSError, pg.PGPError, ValueError, IndexError):
        alive_blob = None   # ninguna subclave viva: no se toca nada (dnf fallará con la llave de siempre: se dice)
        if record is not None:
            record({"kind": "repo_keys", "sev": "high",
                    "detail": tr("Arx's repository key has no signing subkey valid at the trusted time: updates of Arx "
                                 "through dnf will fail until a package with a new key arrives")})
        return []
    erase, reimport = plan(want, imported(run), retired(retired_path))
    done = []
    for nvr, fpr in erase:
        if _erase(nvr, fpr, run):
            done.append(tr("removed {fpr}", fpr=fpr[-16:]))
    if reimport:
        import tempfile
        alive_path, tmp = rpm_key, None
        if expired:   # sin las caducadas: un fichero aparte (el del paquete no se toca)
            fd, tmp = tempfile.mkstemp(prefix="arx-repokey-", suffix=".asc")
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(pg.armor(alive_blob))
            alive_path = tmp
        try:
            ok = run(["rpmkeys", "--import", alive_path], capture_output=True, text=True, timeout=60).returncode == 0
        except (OSError, subprocess.SubprocessError):
            ok = False
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
        done.append(tr("imported {path}", path=rpm_key) if ok else tr("could not import {path}", path=rpm_key))
    if done:
        cleared = clear_dnf_caches(caches)
        if cleared:
            done.append(tr("emptied the dnf cache of Arx's repository"))
        if record is not None:
            record({"kind": "repo_keys", "sev": "low",
                    "detail": tr("Arx's repository keys in the rpm database were brought up to date: {what}",
                                 what="; ".join(done))[:400]})
    return done


def upkeep_due(record=None, now: float | None = None) -> list[str]:
    """Desde el bucle del guardián: al arrancar y cada 6 h, solo como root en Linux."""
    now = time.monotonic() if now is None else now
    if _last[0] and now - _last[0] < EVERY_S:
        return []
    _last[0] = now
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return []
    return upkeep(record=record)


# ── para arx doctor ──────────────────────────────────────────────────────────
def _same(a: str, b: str) -> bool:
    try:
        with open(a, "rb") as fa, open(b, "rb") as fb:
            return fa.read() == fb.read()
    except OSError:
        return False


def _remote_gpgkey(repofile: str) -> bool:
    """El arx.repo de Pages de antes de 0.1.2 tomaba la llave de la red (gpgkey=https://…, S-H6)."""
    try:
        with open(repofile, encoding="utf-8", errors="replace", newline="\n") as f:
            return any(ln.strip().lower().startswith(("gpgkey=http://", "gpgkey=https://")) for ln in f)
    except OSError:
        return False


def status(run=runcmd.run, apt_keyring: str = APT_KEYRING, apt_pkg: str = APT_PKG_KEYRING,
           dnf_keyfile: str = DNF_KEYFILE, rpm_key: str = RPM_KEY,
           dnf_repofile: str = DNF_REPOFILE) -> tuple[str, str, str]:
    """(«ok»|«warn», detalle, arreglo). Sin repositorio configurado, ok."""
    problems, fixes, seen = [], [], []
    if _remote_gpgkey(dnf_repofile):
        seen.append("dnf")
        problems.append(tr("{path} takes Arx's key from the network: whoever controls that site could slip in "
                           "another one", path=dnf_repofile))
        fixes.append(tr("run install.sh again: it switches it to the local key file (manual, 3.2): "
                        "sudo ARX_FROM=repo sh install.sh"))
    if os.path.isfile(apt_keyring):
        seen.append("apt")
        if os.path.isfile(apt_pkg) and not _same(apt_keyring, apt_pkg):
            problems.append(tr("{path} is not the keyring this Arx brings: when the previous key retires, apt will "
                               "stop seeing Arx's updates", path=apt_keyring))
            fixes.append(tr("sudo cp {src} {dst}", src=apt_pkg, dst=apt_keyring))
    if os.path.isfile(dnf_keyfile):
        seen.append("dnf")
        pg = _pgp()
        try:
            same_keys = pg.read_keyring(dnf_keyfile) == pg.read_keyring(rpm_key)
        except (OSError, pg.PGPError, ValueError):
            same_keys = True   # sin el fichero del paquete no hay con qué comparar
        if not same_keys:
            problems.append(tr("{path} is not the key this Arx brings", path=dnf_keyfile))
            fixes.append(tr("sudo cp {src} {dst}", src=rpm_key, dst=dnf_keyfile))
        if runcmd.tool("rpm"):
            erase, _ = plan(wanted(rpm_key), imported(run), retired())
            if erase:
                problems.append(tr("the rpm database has an outdated Arx key ({n}): the service renews it",
                                   n=len(erase)))
                from arx.modules import service
                fixes.append(tr("{cmd}  (or wait: it checks every 6 h)", cmd=service.restart_order()))
    if problems:
        return "warn", "; ".join(problems), " · ".join(fixes)
    if not seen:
        return "ok", tr("no Arx repository configured here"), ""
    return "ok", tr("Arx's repository keys match this version ({where})", where=", ".join(seen)), ""
