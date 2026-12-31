"""Arx · response · vault: la copia segura de los ficheros críticos y su restauración (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import stat
import sys
import time

from arx import config
from arx.i18n import tr
from arx.modules import vitals
from arx.redact import printable
from arx.modules.response import _base, actuators, quarantine, tier2
from arx.statelock import serialized
from arx.modules import treeops


# ── vault: respaldo de ficheros críticos y cuarentena ─────────────────────────
def _vault_dir():
    d = config.state_dir() / "vault"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _vault_manifest_path():
    return _vault_dir() / "manifest.json"


@serialized("state")
def backup_critical(paths: dict[str, list[str]]) -> int:
    """Copia los ficheros cubiertos por integridad al vault (0600, solo root).

    Sin copia buena conocida no hay restauración posible: se hace al sellar la base.
    Con el contenido van su modo, su dueño y su etiqueta SELinux (W9): lo que vuelve del vault vuelve como era (un
    /etc/shadow de root:shadow con shadow_t; el ~/.bashrc de su usuario). Lo que cambió solo de metadatos se
    actualiza sin reescribir la copia: respaldar es un momento de confianza (sellar, aceptar).
    Devuelve cuántos ficheros quedaron respaldados (nuevos o cambiados).

    Revisión de la pista 0.1.2: se respalda leyendo por bloques (con `vault.max_file_mb` subido a 1 GiB, cargarlo
    entero tumbaba a Arx con sus 512 MiB de memoria) y, si la ruta es un enlace de root (authselect, alternatives), se
    guarda también su destino para devolverlo como enlace. Las copias de lo vigilado no cuentan contra la cuota.
    """
    manifest = config.read_json(_vault_manifest_path(), {})
    n = 0
    for key, files in paths.items():
        for path in files:
            src = _vault_source(path)
            if src is None:
                continue
            fd, st, label, link = src
            try:
                full, _sparse = quarantine._sha_fd(fd, st.st_size)
                meta = {"mode": st.st_mode & 0o777, "uid": st.st_uid, "gid": st.st_gid}
                if label:
                    meta["selinux"] = label
                entry = manifest.get(path)
                if entry and entry.get("sha256") == full and entry.get("link_target") == link:
                    if any(entry.get(k) != v for k, v in meta.items()) or ("selinux" in entry) != ("selinux" in meta):
                        entry.pop("selinux", None)
                        entry.update(meta)
                    continue
                q = _vault_dir() / f"{hashlib.sha1(os.fsencode(path)).hexdigest()[:12]}.bak"
                tmp = treeops.temp_for(q, q.name + f".{secrets.token_hex(4)}.tmp")
                out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
                digest = hashlib.sha256()
                try:
                    quarantine._copy_sparse(fd, out, st.st_size, digest, full_hash=True)
                    os.fsync(out)
                    os.replace(tmp, q)
                except BaseException:
                    with contextlib.suppress(OSError):
                        treeops.remove(tmp, missing_ok=False)
                    raise
                finally:
                    os.close(out)
                config._fsync_dir(q.parent)
            except OSError as e:
                config.say_unwritten(_vault_dir(), e)   # la copia de antes sigue, con su huella
                continue
            finally:
                os.close(fd)
            manifest[path] = {"key": key, "sha256": digest.hexdigest(), **meta, "backed_at": _base._iso(_base._now()),
                              **({"link_target": link} if link else {})}
            n += 1
    config.write_json(_vault_manifest_path(), manifest)
    return n


def _sealed_files() -> set[str] | None:
    """Los ficheros de la base sellada (por fichero, B77), o None si no se puede saber."""
    from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
    try:
        files = (baseline.load() or {}).get("integrity_files")
    except Exception as _err:  # noqa: BLE001 - sin base legible no se decide nada con ella
        vitals.swallowed("response._sealed_files", _err)
        return None
    return set(files) if isinstance(files, dict) else None


_SHADOW_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-")


def _vault_source(path: str) -> tuple[int, os.stat_result, str | None, str | None] | None:
    """(fd, stat, etiqueta, destino si la ruta es un enlace) de un fichero a respaldar, todo del MISMO descriptor: leer
    por ruta y mirar sus metadatos por ruta otra vez dejaba a un usuario emparejar el contenido de un secreto con su
    propio dueño. Un enlace en el último tramo solo se sigue si es de root y vive en un directorio de root que nadie más
    puede escribir (la regla de safepath): un ~/.ssh/authorized_keys → /etc/shadow no se respalda.

    Revisión 0.1.2, 03-H4: el descriptor es el de `safepath.open_regular` (O_PATH y `fstat` antes de abrir de verdad;
    los directorios del camino, sin enlaces de usuario): con `~/.config/systemd/user/x.wants` cambiado por un enlace a
    /dev entre mirar y abrir, el `open()` de `…/x.wants/watchdog` armaba el watchdog del servidor. Con el tope por
    fichero (03-H11). El que llama cierra el fd."""
    from arx.modules import safepath, selinux
    link = safepath.read_link(path)
    got = safepath.open_regular(path, trusted_link=True)
    if got is None:
        return None
    fd, st = got
    if st.st_size > _vault_limits()[1]:
        os.close(fd)
        return None
    try:
        label = selinux.label_of(fd)
    except OSError:
        label = None
    return fd, st, label, (link[0] if link else None)


def _read_for_vault(path: str) -> tuple[bytes, os.stat_result, str | None] | None:
    """(contenido, stat, etiqueta) de un fichero vigilado (ver `_vault_source`): solo para lo pequeño, la copia de
    seguridad se hace por bloques."""
    from arx.modules import safepath
    src = _vault_source(path)
    if src is None:
        return None
    fd, st, label, _link = src
    try:
        if st.st_size > _base.VAULT_MEM_MAX:
            return None
        data = safepath.read_fd(fd, _base.VAULT_MEM_MAX + 1)
        return (data, st, label) if len(data) <= _base.VAULT_MEM_MAX else None
    except OSError:
        return None
    finally:
        os.close(fd)


def _restore_owner(path: str, meta: dict) -> tuple[int, int] | None:
    """El dueño con el que vuelve: el respaldado. En un respaldo de antes de 0.1.0 (sin dueño), root: NUNCA el del
    fichero que hay ahora (es el que dejó el atacante: un chown a su usuario le daría /etc/passwd) ni el del directorio
    (esas versiones respaldaban siguiendo enlaces: un ~/.ssh/authorized_keys → /etc/shadow volvería a manos del
    usuario). Los de contraseñas, root con el grupo shadow si existe. El sellado siguiente guarda el dueño de verdad."""
    if isinstance(meta.get("uid"), int) and isinstance(meta.get("gid"), int):
        return meta["uid"], meta["gid"]
    if path in _SHADOW_FILES:
        import grp
        try:
            return 0, grp.getgrnam("shadow").gr_gid
        except KeyError:
            return 0, 0
    return None


def _restore_label(path: str, meta: dict, mode: int) -> str | None:
    """La etiqueta SELinux con la que vuelve: la respaldada; si el respaldo no la guardó, la que da la política a esa
    ruta. Sin SELinux, ninguna."""
    from arx.modules import selinux
    if not selinux.enabled():
        return None
    if selinux.valid(meta.get("selinux")):
        return meta["selinux"]
    return selinux.default_label(path, stat.S_IFREG | (mode & 0o777))


def _vault_limits(cfg: dict | None = None) -> tuple[int, int]:
    """(cuota del vault, tope por fichero) en bytes: los de `arx config` (vault.quota_mb, vault.max_file_mb) o los de
    por defecto. Un valor raro no desactiva nada: se queda en sus límites."""
    if cfg is None:
        try:
            cfg = config.load_config() or {}
        except Exception:  # noqa: BLE001 - sin configuración legible, los de por defecto
            cfg = {}
    v = cfg.get("vault") if isinstance(cfg.get("vault"), dict) else {}

    def mb(key, default, lo, hi):
        try:
            n = int(v.get(key, default))
        except (TypeError, ValueError):
            n = default
        return min(max(n, lo), hi) << 20
    return mb("quota_mb", _base.VAULT_QUOTA_MB, 64, 1 << 20), mb("max_file_mb", _base.VAULT_FILE_MAX_MB, 1, 1024)


_usage: dict = {"t": None, "n": 0}
USAGE_TTL_S = 30


def vault_usage(fresh: bool = False) -> int:
    """Lo que ocupa la evidencia del vault en disco (bloques de verdad: un fichero disperso cuenta lo que tiene, y un
    contenido repetido, enlazado, una vez; los respaldos de lo vigilado, no: tienen su propio tope por fichero y nunca
    se les niega sitio). Se mide como mucho cada USAGE_TTL_S y se suma lo que Arx copia entre medias: el barrido de
    una intrusión no recorre el vault una vez por fichero."""
    if not fresh and _usage["t"] is not None and time.monotonic() - _usage["t"] < USAGE_TTL_S:
        return _usage["n"]
    seen, total = set(), 0
    try:
        with os.scandir(_vault_dir()) as it:
            for e in it:
                if not e.name.startswith("q-"):
                    continue   # la cuota es de la evidencia: los respaldos de lo vigilado (*.bak) no cuentan (O-11)
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) not in seen:
                    seen.add((st.st_dev, st.st_ino))
                    total += st.st_blocks * 512
    except OSError:
        pass
    _usage.update(t=time.monotonic(), n=total)
    return total


def vault_copy(path: str) -> bytes | None:
    """La copia buena de un fichero vigilado, si la hay (para el diff de una alerta)."""
    manifest = config.read_json(_vault_manifest_path(), {})
    if path not in manifest or path.startswith(str(_vault_dir())):
        return None
    try:
        with open(_vault_dir() / f"{hashlib.sha1(os.fsencode(path)).hexdigest()[:12]}.bak", "rb") as f:
            return f.read()
    except OSError:
        return None


def vault_entries() -> dict[str, tuple[bytes, dict]]:
    """{ruta: (copia buena, {"mode": …})} de los ficheros respaldados (sin la cuarentena)."""
    out = {}
    for path, meta in config.read_json(_vault_manifest_path(), {}).items():
        if path.startswith(str(_vault_dir())) or "quarantined_from" in meta:
            continue
        data = vault_copy(path)
        if data is not None:
            out[path] = (data, {"mode": meta.get("mode")})
    return out


def _restore_from_vault(key: str, current_files: list[str] | None = None, only: str | None = None,
                        kind: str | None = None) -> str:
    """Restaura el estado sellado de una clave de integridad desde el vault.

    Dos casos, ambos con evidencia preservada:
      · fichero CON copia buena alterado o ausente → cuarentena de la versión hostil
        (si existe) + restauración del respaldo con su modo original;
      · fichero SIN copia buena presente ahora bajo la clave → no existía al sellar:
        es un intruso (persistencia plantada) → cuarentena directa, no hay nada que
        restaurar.

    Lo intacto no se toca: restaurar ficheros que no cambiaron sería ruido forense.
    `current_files` se puede inyectar en pruebas; por defecto se deriva de la clave.
    """
    manifest = config.read_json(_vault_manifest_path(), {})
    own = tier2._arx_own_paths()
    actuators.note_own_write(os.path.realpath(sys.executable), self_write=True)   # lo que escribe este proceso no es un intruso
    if only is not None and only in own:
        return tr("'{path}' belongs to Arx itself: it is not restored or quarantined", path=only)
    if only is not None:  # B77: la alerta es de un fichero; se restaura ese y nada más
        current_files = [only] if os.path.lexists(only) else []
        known = {only: manifest[only]} if only in manifest and not only.startswith(str(_vault_dir())) else {}
    else:
        if current_files is None:
            from arx.modules import baseline  # perezoso: baseline importa response (gancho de sellado)
            current_files = baseline.integrity_paths().get(key, [])
        known = {p: m for p, m in manifest.items()
                 if m.get("key") == key and not p.startswith(str(_vault_dir()))}
    # las piezas de Arx nunca: instaladas después de sellar parecerían intrusas y se pondrían en cuarentena
    known = {p: m for p, m in known.items() if p not in own}
    current_files = [p for p in current_files if p not in own]
    restored, quarantined = [], []
    from arx.modules import safepath
    for path, meta in known.items():
        bak = _vault_dir() / f"{hashlib.sha1(os.fsencode(path)).hexdigest()[:12]}.bak"
        if not bak.is_file():
            continue
        state = _vault_state(path, meta, bak)
        if state == "intact":
            continue  # intacto: no tocar (también un enlace de root que sigue siendo el que era: authselect, *.wants)
        if state == "changed":
            # la versión hostil no se pierde: es evidencia (un enlace, como enlace). Se copia y la buena la sustituye de
            # golpe (W9): antes se quitaba primero y había un instante sin /etc/shadow
            q = quarantine.quarantine_file(path, remove=False, restorable=True, persistence=True, kind=kind)
            if q:
                quarantined.append(q)
        # revisión de seguridad de la fase 1: los grupos nuevos vigilan rutas de usuarios (~/.bashrc, sus unidades de
        # systemd). Escribir siguiendo enlaces dejaba al usuario redirigir la escritura de root a /etc/passwd: se
        # sustituye el nombre (también un enlace que alguien puso), nunca se escribe a través de él. Lo que era un
        # enlace de root al respaldarlo vuelve como ese enlace; lo demás, por bloques desde su copia.
        mode = int(meta.get("mode", 0o600))
        if meta.get("link_target"):
            done = safepath.replace_link(path, str(meta["link_target"]), owner=_restore_owner(path, meta))
        else:
            with open(bak, "rb") as good:
                done = safepath.replace_file(path, good, mode, owner=_restore_owner(path, meta),
                                             label=_restore_label(path, meta, mode))
        if done == "unsafe":
            _base.record({"kind": "restore_refused", "detail": path,
                    "result": tr("the path goes through a link someone else controls: not restored")})
            continue
        if done == "error":
            _base.record({"kind": "restore_refused", "detail": path, "result": tr("could not be written: not restored")})
            continue
        if done == "label":
            _base.record({"kind": "restore_label", "sev": "high", "detail": path,
                    "result": tr("restored, but its SELinux label could not be set: run  restorecon -v {path}",
                                 path=printable(path))})
        restored.append(path)
    sealed = _sealed_files()
    for path in sorted(set(current_files) - set(known)):
        # Intruso: lo que no estaba al sellar. Lo dice la base sellada (fichero a fichero); lo que estaba y no se pudo
        # respaldar no es intruso. Sin base por fichero, solo si el vault conoce esta clave: sin ninguna copia suya,
        # «sin copia» no distingue lo plantado de lo legítimo (se ponían en cuarentena TODOS los sudoers del host)
        if sealed is not None:
            if path in sealed:
                continue
        elif not known and only is None:
            continue
        q = quarantine.quarantine_file(path, persistence=True, kind=kind)   # lo plantado: lo lee root (cron, systemd, sudoers.d…)
        if q:
            quarantined.append(q)
    if not restored and not quarantined:
        if not known and only is not None and not os.path.lexists(only):
            # ya no está porque Arx lo puso en cuarentena (la contención quita la crontab de la cuenta antes de llegar
            # aquí): no falta nada que restaurar a mano (señuelo, 9-dic: el incidente pedía restaurar «cron»)
            at = max((str(m.get("at") or "") for m in manifest.values() if m.get("quarantined_from") == only),
                     default=None)
            if at is not None:
                return tr("'{path}' is already in quarantine (since {at}): nothing to restore", path=printable(only),
                          at=at)
        if not known:
            return tr("no backup in the vault for '{key}': manual restore needed", key=key)
        return tr("'{key}' already matches the sealed version: nothing to restore", key=key)
    return (tr("restored {n} file(s) of '{key}' from the vault; hostile versions quarantined: {n2}",
               n=len(restored), key=key, n2=len(quarantined)))


def _vault_state(path: str, meta: dict, bak) -> str:
    """«intact», «changed» o «absent»: lo que hay ahora en `path` frente a su copia buena del vault.

    Revisión 0.1.2, 03-H4: lo que hay ahora en una ruta que puede escribir su usuario (~/.bashrc,
    ~/.ssh/authorized_keys) se mira sin seguir enlaces ni quedarse esperando (antes, `open(path).read()` seguía un enlace
    a /dev/zero, se colgaba para siempre en un FIFO y abría /dev/watchdog), por bloques y con el sha del fichero entero.
    Revisión de la pista: un enlace de root que sigue siendo el que era (authselect: /etc/pam.d/system-auth, las
    unidades habilitadas en *.wants) es «intacto» aunque no sea un fichero: restaurar el grupo entero lo convertía en
    una copia y rompía authselect."""
    from arx.modules import custody, integrity, safepath
    cur, _data = integrity._read_safely(path)
    if cur is None:
        return "absent"
    if custody.covers(path, real=True):
        return "intact"          # nadie lo escribe mientras está en custodia, y Arx tampoco
    try:
        good_size = os.path.getsize(bak)
    except OSError:
        return "changed"
    good_sha = meta.get("sha256")
    if "link" in cur:
        if meta.get("link_target") is not None and cur["link"] == meta["link_target"]:
            return "intact"
        src = _vault_source(path)   # solo un enlace de root en un directorio de root; el de un usuario, cambio
        if src is None:
            return "changed"
        fd, st, _label, _link = src
        try:
            same = st.st_size == good_size and quarantine._sha_fd(fd, st.st_size)[0] == good_sha
        except OSError:
            same = False
        finally:
            os.close(fd)
        return "intact" if same else "changed"
    if "special" in cur or cur.get("size") != good_size or meta.get("link_target"):
        return "changed"
    got = safepath.open_regular(path, strict=False)
    if got is None:
        return "changed"
    fd, st = got
    try:
        return "intact" if st.st_size == good_size and quarantine._sha_fd(fd, st.st_size)[0] == good_sha else "changed"
    except OSError:
        return "changed"
    finally:
        os.close(fd)
