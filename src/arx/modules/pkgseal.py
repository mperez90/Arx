"""Arx · pkgseal: los manifiestos de paquete, sellados fuera del alcance de root (0.1.2 · lim-confianza, L3-1, L3-4).

Límite que cierra (L3-1, también L1-12): `.md5sums`, los Conffiles de `/var/lib/dpkg/status` y `dpkg.log` los escribe
root. Arx juzgaba con ellos si un fichero «es el que instaló su paquete»: un root que cambia `/usr/sbin/sshd` y reescribe
su línea del `.md5sums` (MITRE T1554) lo dejaba intacto, y un .deb fabricado con el nombre y la versión del de Debian
pasaba por firmado.

Dos piezas, como debsums --generate=keep y los registros de transparencia, pero sin creer a nada que escriba root:
  · la PRUEBA (aptchain): el manifiesto instalado de cada paquete se compara con el del .deb cuyo sha256 está en un
    índice firmado por una llave fijada (InRelease → Packages → .deb → control.tar). «signed», «mismatch», «local»;
  · el SELLO: la huella (sha256) del `.md5sums` y de los Conffiles de cada paquete, con la versión y el nivel, en
    `pkgseal.json`; su resumen va al registro encadenado (logchain: llave que avanza, testigo, ancla externa). Root
    puede escribir el fichero; no puede reescribir el sello de una época pasada sin que se note.

Lo que se dice (hallazgos persistentes, en cada barrido mientras dure):
  · manifest_mismatch (crit): la distribución firmó otro contenido para esa versión (un paquete fabricado o un
    manifiesto editado);
  · manifest_tamper (crit): el manifiesto cambió sin que cambiara la versión y no es una reinstalación del .deb firmado;
  · repo_key_untrusted (high, L3-4): una llave nueva en los llaveros de apt que no trajo un paquete verificado; Arx no
    la usa para verificar;
  · repo_unauthenticated (high, L3-4): una fuente `trusted=yes` o apt configurado para aceptar lo que no está firmado.

Primera vez (TOFU, como un ancla de SSH): lo instalado se sella tal cual («tofu») y se verifica en segundo plano, lo más
sensible primero, con un presupuesto de descarga por día. Desde ahí, cada transacción se juzga contra lo firmado con el
.deb que acaba de usar dpkg (el gancho lo enlaza en `pkgdebs` antes de desempaquetar).

En rpm no hace falta sello de manifiestos: la cabecera instalada lleva la firma de la distribución (rpmsig la comprueba
contra las llaves fijadas). Aquí solo se fijan las llaves (anchors) para las dos familias.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
import time

from arx import config
from arx.i18n import tr

STATUS = "/var/lib/dpkg/status"
STATE = "pkgseal.json"
SPOOL = "pkgdebs"
DOWNLOAD_BUDGET = 256 * 1024 * 1024     # bytes al día para bajar .deb que no están en ninguna caché
VERIFY_PER_RUN = 64                     # paquetes verificados por pasada (el resto, en la siguiente)
SPOOL_MAX_AGE_S = 86400
EVERY_S = 6 * 3600                      # repaso aunque dpkg no haya cambiado (verificar lo pendiente)
# lo más sensible se verifica primero (la puerta de entrada y lo que juzga a los demás)
PRIORITY = ("openssh-server", "openssh-client", "sudo", "login", "passwd", "libpam-modules", "libpam-runtime",
            "libc6", "libc-bin", "systemd", "dpkg", "apt", "coreutils", "util-linux", "procps", "bash", "dash",
            "openssl", "libssl3", "libssl3t64", "cron", "debian-archive-keyring", "ubuntu-keyring", "gnupg", "gpgv",
            "sqv", "python3", "arx")
_lock = threading.Lock()
_run_lock = threading.Lock()
_last = [0.0, None]          # (cuándo, generación)
_mem: dict = {"sig": None, "store": None}


def _path():
    return config.state_dir() / STATE


def spool_dir():
    return config.state_dir() / SPOOL


def load() -> dict:
    p = _path()
    try:
        st = os.stat(p)
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return {}
    with _lock:
        if _mem["sig"] == sig and _mem["store"] is not None:
            return _mem["store"]
    d = config.read_json(p, {})
    d = d if isinstance(d, dict) else {}
    with _lock:
        _mem.update(sig=sig, store=d)
    return d


def root_of(store: dict) -> str:
    body = {k: store.get(k) for k in ("anchors", "pkgs")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _save(store: dict) -> None:
    config.write_json(_path(), store)
    with _lock:
        _mem.update(sig=None, store=None)


# ── /var/lib/dpkg/status ────────────────────────────────────────────────────
def read_status(path: str | None = None) -> dict:
    """{«nombre:arq»: {name, arch, version, conffiles: {ruta: md5}}} de lo instalado (Status: install ok installed,
    o a medio configurar: el fichero ya está en el disco)."""
    try:
        text = open(path or STATUS, encoding="utf-8", errors="replace").read()
    except OSError:
        return {}
    out = {}
    for stanza in text.split("\n\n"):
        f: dict[str, str] = {}
        key = None
        for line in stanza.splitlines():
            if line[:1] in (" ", "\t") and key:
                f[key] += "\n" + line.strip()
                continue
            k, sep, v = line.partition(":")
            if sep:
                key = k.strip().lower()
                f[key] = v.strip()
        st = f.get("status", "").split()
        if not f.get("package") or len(st) < 3 or st[2] not in ("installed", "unpacked", "half-configured",
                                                                 "triggers-awaited", "triggers-pending"):
            continue
        conf = {}
        for line in f.get("conffiles", "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and re.fullmatch(r"[0-9a-f]{32}", parts[1]) and "obsolete" not in parts[2:]:
                conf[parts[0]] = parts[1]
        arch = f.get("architecture", "")
        out[f"{f['package']}:{arch}"] = {"name": f["package"], "arch": arch, "version": f.get("version", ""),
                                        "conffiles": conf}
    return out


def _digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _conf_digest(conf: dict) -> str:
    return hashlib.sha256(json.dumps(conf, sort_keys=True).encode()).hexdigest()


# ── llaves fijadas (L3-4) ───────────────────────────────────────────────────
def _backend() -> str:
    try:
        from arx.modules import pkgdb
        return pkgdb.backend()
    except Exception:  # noqa: BLE001
        return "none"


def current_anchors() -> dict:
    """{huella de primaria: [llaveros donde está]} de lo que apt (o dnf/rpm: los gpgkey de los repositorios con
    gpgcheck) tiene hoy en disco."""
    from arx.modules import aptchain
    if _backend() == "rpm":
        from arx.modules import rpmtrust
        files = rpmtrust.repo_key_files()
    else:
        files = aptchain.keyring_files()
    out: dict[str, list[str]] = {}
    for f in files:
        for c in aptchain.keyring_certs(f):
            out.setdefault(c.fpr, []).append(f)
    return out


def anchor_certs(store: dict) -> list:
    """Las llaves con que Arx comprueba los índices: solo las fijadas, leídas de los llaveros donde se fijaron (y de
    la copia que guarda Arx, por si root borra el fichero). Un llavero que hoy trae OTRA llave con la misma huella no
    existe (la huella es el sha1 de la llave)."""
    from arx import openpgp
    from arx.modules import aptchain
    pinned = set((store.get("anchors") or {}).keys())
    certs, seen = [], set()
    for fpr, info in (store.get("anchors") or {}).items():
        for f in info.get("files") or []:
            for c in aptchain.keyring_certs(f):
                if c.fpr in pinned and c.fpr not in seen:
                    seen.add(c.fpr)
                    certs.append(c)
    keep = config.state_dir() / "pkgseal-keys.gpg"
    if pinned - seen:
        try:
            for c in openpgp.read_keyring(keep.read_bytes()):
                if c.fpr in pinned and c.fpr not in seen:
                    seen.add(c.fpr)
                    certs.append(c)
        except (OSError, openpgp.Error, ValueError):
            pass
    return certs


def _keep_keys(files: list[str]) -> None:
    """Copia de los llaveros fijados (binarios, concatenados) en el estado de Arx: si root borra o cambia uno, Arx sigue
    pudiendo comprobar con la llave que fijó."""
    from arx import openpgp
    blobs = []
    for f in files:
        try:
            raw = open(f, "rb").read(openpgp.MAX_INPUT)
            blobs.append(openpgp.dearmor(raw.decode("ascii", "replace"), "PUBLIC KEY BLOCK")
                         if raw[:5] == b"-----" else raw)
        except (OSError, openpgp.Error):
            continue
    if blobs:
        p = config.state_dir() / "pkgseal-keys.gpg"
        tmp = p.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(b"".join(blobs))
        os.replace(tmp, p)


def _owned_and_verified(path: str, store: dict) -> str | None:
    """El paquete verificado («signed») dueño de ese llavero, si el fichero es el que trajo; None si no."""
    from arx.modules import provenance
    try:
        owner = provenance.package_of(path)
    except Exception:  # noqa: BLE001 - sin respuesta de dpkg no se adopta nada
        return None
    if not owner:
        return None
    rec = _record_for(store, owner)
    if not rec or rec.get("lvl") != "signed":
        return None
    try:
        ok = provenance.intact(path, owner)
    except Exception:  # noqa: BLE001
        ok = None
    return owner if ok is True else None


def _apt_insecure() -> list[dict]:
    """Lo que hace que apt acepte lo que no está firmado (o congelado): fuentes trusted=yes y opciones de apt.conf."""
    from arx.modules import aptchain
    out = []
    for s in aptchain.sources():
        if s.get("trusted"):
            out.append({"what": "trusted=yes", "where": s.get("file"), "uris": s.get("uris")})
    import glob
    for f in ["/etc/apt/apt.conf", *sorted(glob.glob("/etc/apt/apt.conf.d/*"))]:
        try:
            text = open(f, encoding="utf-8", errors="replace").read(1 << 20)
        except OSError:
            continue
        for opt in ("AllowInsecureRepositories", "AllowDowngradeToInsecureRepositories", "AllowUnauthenticated",
                    "Check-Valid-Until"):
            for m in re.finditer(r"%s\s+\"?(true|1|yes|false|0|no)\"?" % re.escape(opt), text, re.I):
                val = m.group(1).lower() in ("true", "1", "yes")
                if (opt == "Check-Valid-Until") != val:   # Check-Valid-Until false es lo peligroso
                    out.append({"what": f"{opt}={'true' if val else 'false'}", "where": f})
    return out


# ── el paso ─────────────────────────────────────────────────────────────────
def _record_for(store: dict, pkg: str) -> dict | None:
    pkgs = store.get("pkgs") or {}
    if pkg in pkgs:
        return pkgs[pkg]
    name, _, arch = pkg.partition(":")
    if arch:
        return None
    hits = [v for k, v in pkgs.items() if k.split(":", 1)[0] == name]
    return hits[0] if len(hits) == 1 else None


def due(now: float | None = None) -> bool:
    if _backend() not in ("dpkg", "rpm"):
        return False
    now = time.monotonic() if now is None else now
    try:
        from arx.modules import pkgdb
        gen = pkgdb.generation()
    except Exception:  # noqa: BLE001
        gen = None
    return _last[1] != gen or not _last[0] or now - _last[0] >= EVERY_S


def update_safely(record=None) -> None:
    if not _run_lock.acquire(blocking=False):
        return
    try:
        from arx.modules import pkgdb
        _last[1] = pkgdb.generation()
        _last[0] = time.monotonic()
        update(record=record)
    except Exception:  # noqa: BLE001 - un fallo aquí no tumba al guardián; lo dice vitals por el hilo
        pass
    finally:
        _run_lock.release()


def update(record=None, now: float | None = None, download: bool = True, status_path: str | None = None) -> dict:
    """Una pasada: fija las llaves, sella lo nuevo y verifica lo pendiente. Devuelve un resumen."""
    from arx.modules import aptchain
    now = time.time() if now is None else now
    if record is None:
        from arx.modules import response
        record = response.record
    store = dict(load())
    first = not store.get("sealed")
    store["sealed"] = True
    store.setdefault("v", 1)
    anchors = dict(store.get("anchors") or {})
    pkgs = dict(store.get("pkgs") or {})
    events = []
    # 1) llaves
    disk = current_anchors()
    if not anchors:
        anchors = {fpr: {"files": files, "how": "tofu", "since": int(now)} for fpr, files in disk.items()}
        _keep_keys(sorted({f for files in disk.values() for f in files}))
    else:
        for fpr, files in disk.items():
            if fpr in anchors:
                if sorted(anchors[fpr].get("files") or []) != sorted(files):
                    anchors[fpr] = {**anchors[fpr], "files": sorted(set(files) | set(anchors[fpr].get("files") or []))}
                continue
            owner = next((o for o in (_owned_and_verified(f, {"pkgs": pkgs}) for f in files) if o), None)
            if owner:
                anchors[fpr] = {"files": files, "how": f"package:{owner}", "since": int(now)}
                events.append(tr("key {fpr} added by the verified package {pkg}", fpr=fpr[-16:], pkg=owner))
            else:
                store.setdefault("untrusted_keys", {})[fpr] = {"files": files, "since": int(now)}
        _keep_keys(sorted({f for a in anchors.values() for f in a.get("files") or []}))
    accepted = _accepted()
    for fpr, info in list((store.get("untrusted_keys") or {}).items()):
        if f"key|{fpr}" in accepted and fpr in disk:   # `arx accept` con cuenta: pasa a fijada
            anchors[fpr] = {"files": disk[fpr], "how": "accepted", "since": int(now)}
    untrusted = {k: v for k, v in (store.get("untrusted_keys") or {}).items() if k in disk and k not in anchors}
    if _backend() == "rpm":
        # L3-4: en rpm lo que decide es la base (rpm --import); una llave importada a mano que ningún repositorio con
        # gpgcheck usa (ni aceptó una cuenta) firma paquetes que rpm instalará: se dice, y Arx no la usa
        try:
            from arx.modules import repokeys
            for nvr, k in repokeys.imported():
                if k.fpr not in anchors and f"key|{k.fpr}" not in accepted:
                    untrusted.setdefault(k.fpr, {"files": [f"rpmdb:{nvr}"], "since": int(now)})
        except Exception:  # noqa: BLE001 - sin respuesta de rpm, nada nuevo que decir
            pass
    store["untrusted_keys"] = untrusted
    store["anchors"] = anchors
    if _backend() == "rpm":
        from arx.modules import rpmtrust
        store["insecure"] = rpmtrust.unsigned_repos()
    else:
        store["insecure"] = _apt_insecure()
    # 2) paquetes
    inst = read_status(status_path)
    todo = []
    for key, s in inst.items():
        data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
        md5d, cfd = _digest(data), _conf_digest(s["conffiles"])
        rec = pkgs.get(key)
        if rec is None:
            pkgs[key] = {"ver": s["version"], "md5": md5d, "cf": cfd, "lvl": "tofu" if first else "pending",
                         "at": int(now)}
            todo.append(key)
        elif rec.get("ver") == s["version"] and rec.get("md5") == md5d and rec.get("cf") == cfd:
            if (rec.get("bad") or {}).get("kind") == "tamper":   # se volvió a dejar como estaba: lo dicho, dicho está
                rec = dict(rec)
                rec.pop("bad", None)
                pkgs[key] = rec
            if rec.get("lvl") in ("tofu", "pending"):
                todo.append(key)
        elif rec.get("ver") == s["version"]:
            # el manifiesto cambió sin cambiar la versión: solo vale si es el del .deb firmado (una reinstalación)
            rec = dict(rec)
            rec["changed"] = {"md5": md5d, "cf": cfd, "at": int(now)}
            pkgs[key] = rec
            todo.insert(0, key)
        else:
            pkgs[key] = {"ver": s["version"], "md5": md5d, "cf": cfd, "lvl": "pending", "at": int(now),
                         "prev": rec.get("ver"), "prev_lvl": rec.get("lvl")}
            todo.insert(0, key)
    for gone in [k for k in pkgs if k not in inst]:
        del pkgs[gone]
    # 3) verificar (lo cambiado primero, luego lo sensible)
    prio = {n: i for i, n in enumerate(PRIORITY)}

    def order(k):
        """Lo cambiado primero; luego lo que ya tiene su .deb a mano (no cuesta descarga), lo sensible y lo que hace
        más que no se intenta (así lo que no se puede verificar no deja sin turno al resto)."""
        r, s = pkgs[k], inst[k]
        hot = 0 if (r.get("changed") or r.get("lvl") == "pending") else 1
        local = 0 if aptchain.local_debs(s["name"], s["version"], s["arch"]) else 1
        return (hot, local, prio.get(k.split(":", 1)[0], len(prio)), r.get("tried") or 0)
    todo.sort(key=order)
    todo = todo[:VERIFY_PER_RUN]
    certs = anchor_certs(store)
    wanted = {(inst[k]["name"], inst[k]["arch"], inst[k]["version"]) for k in todo}
    records = aptchain.signed_records(certs, wanted) if todo and certs else {}
    budget = _budget(store, now)
    verified = mismatched = 0
    for key in todo:
        s = inst[key]
        lvl, deb = _verify_one(s, records.get((s["name"], s["arch"], s["version"])), download, budget)
        rec = dict(pkgs[key])
        rec["tried"] = int(now)
        changed = rec.pop("changed", None)
        if lvl == "signed":
            if changed:
                rec.update(md5=changed["md5"], cf=changed["cf"])
            rec.update(lvl="signed", deb=deb, at=int(now))
            rec.pop("bad", None)
            verified += 1
        elif lvl == "mismatch":
            # cambiado sin cambiar de versión y distinto de lo firmado: reescrito a mano (probado contra el .deb)
            rec["bad"] = {"kind": "tamper" if changed else "mismatch", "proved": True,
                          "md5": changed["md5"] if changed else rec.get("md5"), "deb": deb, "at": int(now)}
            if not changed:
                rec["lvl"] = "mismatch"
            mismatched += 1
        elif lvl == "local":
            if changed:
                rec["bad"] = {"kind": "tamper", "md5": changed["md5"], "at": int(now)}
            else:
                rec["lvl"] = "local"
                if rec.get("prev_lvl") == "signed":   # lo que era de la distribución, sustituido por algo sin firma
                    rec["bad"] = {"kind": "unsigned", "md5": rec.get("md5"), "at": int(now)}
        else:   # sin prueba posible ahora
            if changed:
                rec["bad"] = {"kind": "tamper", "md5": changed["md5"], "at": int(now)}
        pkgs[key] = rec
    for key, rec in pkgs.items():
        bad = rec.get("bad")
        if bad and _bad_item(key, rec) in accepted:   # aceptado con cuenta: ese contenido pasa a ser el sellado
            rec = dict(rec)
            rec.pop("bad", None)
            if bad.get("md5"):
                rec["md5"] = bad["md5"]
            rec["lvl"] = "accepted"
            pkgs[key] = rec
    store["pkgs"] = pkgs
    store["budget"] = budget
    store["root"] = root_of(store)
    before = load() or {}
    old_root = before.get("root")
    if store != before:
        _save(store)
    if store["root"] != old_root or first:
        try:
            record({"kind": "pkg_manifest_sealed", "sev": "info", "root": store["root"],
                    "packages": len(pkgs), "signed": sum(1 for r in pkgs.values() if r.get("lvl") == "signed"),
                    "detail": tr("package manifests sealed: {n} packages, {s} verified against the distribution's "
                                 "signature", n=len(pkgs), s=sum(1 for r in pkgs.values() if r.get("lvl") == "signed"))
                    + ("; " + "; ".join(events) if events else "")})
        except Exception:  # noqa: BLE001 - el sello vale aunque el registro falle; se repite en la siguiente
            pass
    _clean_spool(now)
    return {"packages": len(pkgs), "verified": verified, "mismatch": mismatched, "anchors": len(anchors),
            "untrusted_keys": len(untrusted)}


def _accepted() -> set[str]:
    try:
        from arx.modules import baseline
        return set(((baseline.load() or {}).get("sets") or {}).get("pkg_trust") or {})
    except Exception:  # noqa: BLE001
        return set()


def _bad_item(key: str, rec: dict) -> str:
    bad = rec.get("bad") or {}
    return f"{bad.get('kind') or rec.get('lvl')}|{key}|{rec.get('ver')}|{bad.get('md5') or rec.get('md5')}"


def _budget(store: dict, now: float) -> list[int]:
    b = store.get("budget")
    day = int(now // 86400)
    if not isinstance(b, list) or len(b) != 2 or b[0] != day:
        return [day, DOWNLOAD_BUDGET]
    return b


def _verify_one(s: dict, recs: list | None, download: bool, budget: list[int]) -> tuple[str | None, str | None]:
    """(nivel, sha256 del .deb) de un paquete instalado contra lo firmado."""
    from arx.modules import aptchain
    if not recs:
        return "local", None
    shas = {r["sha256"] for r in recs}
    data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
    cands = aptchain.local_debs(s["name"], s["version"], s["arch"])
    for deb in cands:
        m = aptchain.deb_manifest(deb)
        if m and m["sha256"] in shas:
            return aptchain.compare(m, data, s["conffiles"]), m["sha256"]
    if not download:
        return None, None
    tmpdir = config.state_dir() / "pkgdebs-dl"
    try:
        os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    except OSError:
        return None, None
    left = [budget[1]]
    for r in recs:
        dest = str(tmpdir / f"{r['sha256']}.deb")
        got = aptchain.download(aptchain.release_urls(r["release"]), r["filename"], r["sha256"], r["size"], dest, left)
        budget[1] = left[0]
        if not got:
            continue
        try:
            m = aptchain.deb_manifest(got)
            if m and m["sha256"] == r["sha256"]:
                return aptchain.compare(m, data, s["conffiles"]), m["sha256"]
        finally:
            try:
                os.unlink(got)
            except OSError:
                pass
    return None, None


def _clean_spool(now: float) -> None:
    d = spool_dir()
    try:
        names = os.listdir(d)
    except OSError:
        return
    for n in names:
        p = os.path.join(d, n)
        try:
            # la hora del enlace va en el nombre (un enlace duro conserva el mtime del .deb, de hace meses)
            born = int(n.split("_", 1)[0]) if n.split("_", 1)[0].isdigit() else os.lstat(p).st_ctime
            if now - born > SPOOL_MAX_AGE_S:
                os.unlink(p)
        except (OSError, ValueError):
            continue


# ── lo que preguntan los demás ──────────────────────────────────────────────
_status_mem: dict = {"sig": None, "data": {}}


def _status_cached() -> dict:
    try:
        st = os.stat(STATUS)
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return {}
    with _lock:
        if _status_mem["sig"] == sig:
            return _status_mem["data"]
    data = read_status()
    with _lock:
        _status_mem.update(sig=sig, data=data)
    return data


def _status_for(pkg: str) -> dict | None:
    data = _status_cached()
    if pkg in data:
        return data[pkg]
    if ":" in pkg:
        return None
    hits = [v for v in data.values() if v["name"] == pkg]
    return hits[0] if len(hits) == 1 else None


def manifest_ok(pkg: str, md5sums_path: str | None = None) -> bool | None:
    """¿Se puede juzgar con el `.md5sums` de ese paquete? True: es el que Arx selló; False: no (la distribución firmó
    otro, o cambió sin cambiar la versión); None: Arx aún no lo ha juzgado (antes de la primera pasada, en rpm, o una
    transacción de hace segundos): quien llama sigue como antes, y la próxima pasada lo juzga contra lo firmado."""
    rec = _record_for(load(), pkg)
    if rec is None:
        return None
    if rec.get("lvl") == "mismatch":
        return False
    if not md5sums_path:
        return True
    try:
        with open(md5sums_path, "rb") as fh:
            cur = _digest(fh.read())
    except OSError:
        return None
    bad = rec.get("bad") or {}
    if bad.get("kind") in ("mismatch", "tamper") and cur == bad.get("md5"):
        return False
    if cur == rec.get("md5"):
        return True
    st = _status_for(pkg)
    if st is not None and st["version"] == rec.get("ver"):
        return False   # la misma versión con otro manifiesto: no se juzga con él (la pasada dirá si es firmado)
    return None


def conffiles_ok(pkg: str) -> bool | None:
    """Lo mismo para los Conffiles del estado de dpkg (los md5 con que provenance juzga un fichero de configuración)."""
    rec = _record_for(load(), pkg)
    st = _status_for(pkg)
    if rec is None or st is None:
        return None
    if rec.get("lvl") == "mismatch":
        return False
    cur = _conf_digest(st["conffiles"])
    if cur == rec.get("cf"):
        return True
    return False if st["version"] == rec.get("ver") else None


def origin(pkg: str) -> str | None:
    """«signed» (verificado contra la firma), «local» (ningún índice firmado sirve esa versión), «mismatch» o None
    (sin verificar todavía)."""
    rec = _record_for(load(), pkg)
    if not rec:
        return None
    if (rec.get("bad") or {}).get("kind") == "mismatch":
        return "mismatch"
    lvl = rec.get("lvl")
    return lvl if lvl in ("signed", "local", "mismatch") else None


def findings(known=None) -> list[dict]:
    """Lo que sigue mal según el sello (cada barrido, mientras dure). `known`: lo aceptado (sets.pkg_trust)."""
    store = load()
    known = _accepted() if known is None else set(known)
    out = []
    for key, rec in (store.get("pkgs") or {}).items():
        bad = rec.get("bad") or {}
        item = _bad_item(key, rec)
        if item in known:
            continue
        if bad.get("kind") == "unsigned":
            out.append({"sev": "high", "kind": "pkg_replaced_unsigned", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg} came from the distribution's signed repository and is now {ver}, "
                                     "a version no signed repository offers", pkg=key, ver=rec.get("ver")),
                        "why": tr("a signed package swapped for an unsigned one is how a backdoored build gets in; "
                                  "if you built it yourself: arx accept"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"pkg_unsigned|{key}"})
            continue
        if rec.get("lvl") == "mismatch" or bad.get("kind") == "mismatch":
            out.append({"sev": "crit", "kind": "manifest_mismatch", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg} {ver}: what is installed is not what the distribution signed for "
                                     "that version (a forged package or an edited checksum list)",
                                     pkg=key, ver=rec.get("ver")),
                        "why": tr("its checksums differ from those of the .deb whose hash the signed index lists "
                                  "(T1554: a replaced program that hides behind its package)"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"manifest_mismatch|{key}"})
        elif bad.get("kind") == "tamper":
            out.append({"sev": "crit", "kind": "manifest_tamper", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg}: its checksum list or its configuration file hashes changed "
                                     "without the package changing version", pkg=key),
                        "why": tr("dpkg rewrites them only when it unpacks the package again; by hand, it is how a "
                                  "replaced program hides (T1554)"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"manifest_tamper|{key}"})
    for fpr, info in (store.get("untrusted_keys") or {}).items():
        if f"key|{fpr}" in known:
            continue
        out.append({"sev": "high", "kind": "repo_key_untrusted", "set": "pkg_trust", "item": f"key|{fpr}",
                    "detail": tr("a new key in apt's trusted keyrings that no verified package brought: {fpr} ({files})",
                                 fpr=fpr[-16:], files=", ".join(info.get("files") or [])[:200]),
                    "why": tr("whoever adds a key there can sign packages apt will install; Arx does not use it to "
                              "verify anything until you accept it"),
                    "target": {"key": fpr}, "fp_key": f"repo_key_untrusted|{fpr}"})
    for ins in store.get("insecure") or []:
        item = f"insecure|{ins.get('where')}|{ins.get('what')}"
        if item in known:
            continue
        out.append({"sev": "high", "kind": "repo_unauthenticated", "set": "pkg_trust", "item": item,
                    "detail": tr("apt accepts what nobody signed: {what} in {where}", what=ins.get("what"),
                                 where=ins.get("where")),
                    "why": tr("packages from there install without a signature check"),
                    "target": {"file": ins.get("where")}, "fp_key": f"repo_unauthenticated|{ins.get('where')}|"
                                                                   f"{ins.get('what')}"})
    return out
