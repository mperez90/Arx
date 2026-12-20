"""Paso de los ficheros que vigila el gate a la forma que lee el cargador estricto (U1, cuentasfix4).

Hasta 0.1.2rc3 config.json, accounts.json, secrets.json, remote.json, mode.json y pause.json se leían con
`json.loads` sobre los bytes: valían UTF-16 y, de una clave repetida, la última. Desde 0.1.2 se leen con el cargador
estricto (config.parse_strict), el mismo en el gate, el guardián y la CLI. Un fichero editado a mano que el lector de
antes aceptaba se pasa aquí a su forma canónica antes de que ningún proceso de la versión nueva lo lea:

  · solo si el estricto lo rechaza y el de antes lo aceptaba; se escribe lo que leía el de antes;
  · el original se guarda aparte (`<fichero>.pre-0.1.2-<fecha>`) y se avisa una vez;
  · lo mismo con su copia `.bak`;
  · lo que no se puede pasar (no es JSON, o no cabe en lo que Arx lee) se dice y se deja como está.

Lo lanza el postinst (`arx migrate-state`) antes de cualquier otra orden de Arx, y cada proceso de Arx como root lo
comprueba una vez por versión al arrancar (`ensure`), por si alguno se adelanta. Solo durante la instalación del
paquete de Arx (V4, comprobado: un gestor de paquetes por encima, o uno instalando Arx ahora): fuera de ella se deja la
marca y un fichero que el cargador estricto no lee es un fichero dañado, sin migrar."""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

from arx import __version__, config

MARK = ".state-migrated"
NAMES_CONFIG = ("config.json", "accounts.json", "secrets.json", "remote.json")
NAMES_STATE = ("mode.json", "pause.json")
READ_MAX = 256 << 20     # lo más que se lee de uno (lo que pase de los topes de Arx tampoco se puede pasar)


def _files() -> list[Path]:
    out = []
    for d, names in ((config.config_dir(), NAMES_CONFIG), (config.state_dir(), NAMES_STATE)):
        for name in names:
            for p in (d / name, d / (name + ".bak")):
                if p.is_file():
                    out.append(p)
    return out


def _cap_name(p: Path) -> Path:
    """El nombre con el que se miran los topes (el de la copia `.bak` es el de su fichero)."""
    return p.with_name(p.name[:-4]) if p.name.endswith(".bak") else p


def _why(raw: bytes) -> str:
    """Qué tenía que el cargador estricto no lee (para el aviso)."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(raw) > 1 and (raw[0] == 0 or raw[1] == 0)):
        return "utf-16"
    seen = []

    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            seen.append(True)
        return dict(items)
    try:
        json.loads(raw, object_pairs_hook=pairs)
    except ValueError:
        return "damaged"
    return "repeated-key" if seen else "number"


def migrate_one(p: Path) -> dict | None:
    """Pasa un fichero a su forma canónica si hace falta. None si ya la tenía; si no, qué se hizo."""
    try:
        with open(p, "rb") as f:
            raw = f.read(READ_MAX + 1)
        st = os.stat(p)
    except OSError:
        return None
    try:
        config.parse_strict(_cap_name(p), raw)
        return None
    except config.TooLarge:
        return {"path": str(p), "done": False, "why": "too-large", "size": len(raw)}
    except (ValueError, RecursionError):
        pass
    if len(raw) > READ_MAX:
        return {"path": str(p), "done": False, "why": "too-large", "size": len(raw)}
    why = _why(raw)
    try:
        data = json.loads(raw)     # como leía la versión anterior
    except (ValueError, RecursionError):
        return {"path": str(p), "done": False, "why": "damaged"}
    text = json.dumps(data, ensure_ascii=False)
    try:
        canon = text.encode("utf-8")
    except UnicodeEncodeError:
        canon = json.dumps(data).encode("ascii")
    try:
        config.parse_strict(_cap_name(p), canon)
    except config.TooLarge:
        return {"path": str(p), "done": False, "why": "too-large", "size": len(canon)}
    except (ValueError, RecursionError):
        return {"path": str(p), "done": False, "why": why}
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    aside = p.with_name(f"{p.name}.pre-0.1.2-{stamp}")
    tmp = p.with_name(f".{p.name}.{os.getpid()}.migrate.tmp")
    try:
        os.link(p, aside)          # el original, tal cual (mismo inodo, mismos permisos)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), st.st_mode & 0o777)
        with os.fdopen(fd, "wb") as f:
            f.write(canon)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
        os.replace(tmp, p)
        dfd = os.open(p.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return {"path": str(p), "done": False, "why": f"os:{e.errno}"}
    return {"path": str(p), "done": True, "why": why, "aside": str(aside)}


def migrate() -> list[dict]:
    return [r for r in (migrate_one(p) for p in _files()) if r]


def _lang() -> None:
    """El idioma de los avisos sin leer config.json con el cargador (aún puede no estar pasado)."""
    if os.environ.get("ARX_LANG"):
        return
    try:
        lang = json.loads(config.config_path().read_bytes()).get("lang")
    except (OSError, ValueError, AttributeError):
        lang = None
    os.environ["ARX_LANG"] = lang if lang in ("es", "en") else "en"


def _text(r: dict) -> str:
    from arx.i18n import tr
    whys = {"utf-16": tr("it was in UTF-16"), "repeated-key": tr("it had a repeated key"),
            "number": tr("it had an overlong number"), "damaged": tr("it is not JSON"),
            "too-large": tr("it is larger than what Arx reads")}
    why = whys.get(r["why"], r["why"])
    if r["done"]:
        return tr("arx: {path} was rewritten the way Arx reads it now ({why}); the original is kept as {aside}",
                  path=r["path"], why=why, aside=r["aside"])
    extra = tr(" (or rebuild it from what self-protection holds:  sudo arx protect revert)") \
        if os.path.basename(r["path"]).startswith("accounts.json") else ""
    return tr("arx: {path} cannot be read the way Arx reads it now ({why}) and was left as it is: fix it by "
              "hand{extra}", path=r["path"], why=why, extra=extra)


def _tell(results: list[dict], out=None) -> None:
    """Se dice en la actualización y, una vez, en el registro de incidentes."""
    out = out or sys.stderr
    for r in results:
        print(_text(r), file=out)
    try:
        from arx.modules import response
        for r in results:
            response.record({"kind": "state_migrated" if r["done"] else "state_unmigrated",
                             "sev": "med" if r["done"] else "high", "item": os.path.basename(r["path"]),
                             "detail": _text(r)})
    except Exception:  # noqa: BLE001 - avisar nunca rompe la actualización
        pass


def _mark_path() -> Path:
    return config.state_dir() / MARK


def done_for_this_version() -> bool:
    try:
        return _mark_path().read_text().strip() == __version__
    except OSError:
        return False


TRANSACTION_MARK = "/run/arx/package-transaction"   # lo deja el preinst del paquete (con su versión) y lo quita el postinst
TRANSACTION_FRESH_S = 3600


def _transaction_mark_is_mine() -> bool:
    """¿El preinst del paquete de ESTA versión dejó su marca hace poco (root, en /run)?"""
    try:
        st = os.stat(TRANSACTION_MARK)
        with open(TRANSACTION_MARK) as f:
            text = f.read(64).strip()
    except OSError:
        return False
    return st.st_uid == 0 and text == __version__ and 0 <= time.time() - st.st_mtime <= TRANSACTION_FRESH_S


def in_package_transaction() -> bool:
    """¿Se está instalando el paquete de Arx (W3)? La marca del preinst de esta versión, y un gestor de paquetes de
    verdad (su ejecutable, por ruta e inodo): por encima de este proceso (el postinst), o en marcha ahora (un proceso de
    Arx que se adelanta entre el desempaquetado y el postinst). Un proceso que solo se llama como un gestor no basta."""
    try:
        if not _transaction_mark_is_mine():
            return False
        from arx.modules import kguard
        if kguard.package_transaction(os.getpid()):
            return True
        for pid in (p for p in os.listdir("/proc") if p.isdigit()):
            if kguard.package_transaction(int(pid), depth=1):
                return True
        return False
    except Exception:  # noqa: BLE001 - sin poder comprobarlo, no se migra
        return False


def _write_mark() -> None:
    try:
        sdir = config.state_dir()
        if sdir.is_dir():
            tmp = sdir / f".{MARK}.{os.getpid()}.tmp"
            tmp.write_text(__version__ + "\n")
            os.replace(tmp, _mark_path())
    except OSError:
        pass


def run(out=None) -> int:
    """El paso entero, como root: pasa lo que haga falta, lo dice y deja la marca de esta versión."""
    before = os.environ.get("ARX_LANG")
    _lang()
    try:
        results = migrate()
        _tell(results, out)
    finally:
        if before is None:
            os.environ.pop("ARX_LANG", None)
        else:
            os.environ["ARX_LANG"] = before
    if any(str(r.get("why", "")).startswith("os:") for r in results):
        return 1   # no se pudo escribir (un proceso sin permiso sobre /etc/arx): otro como root lo vuelve a intentar
    _write_mark()
    return 0


FIRST_MARK = ".gate-first"   # selfprotect.FIRST_MARK


def note_first_start() -> None:
    """W5: instalándose el paquete sin estado del gate ni su llave (una instalación nueva, o desde una versión que no
    los tenía), lo deja dicho: el primer arranque del gate sin estado es una primera vez, no un estado desaparecido.
    Lo gasta el gate al escribir su primer estado."""
    from arx import accounts
    try:
        sdir = config.state_dir()
        for name in (accounts.GATE_STATE, "arx-gate-auth.tpmkey"):   # el estado del gate y su llave (tpmseal)
            try:
                os.stat(sdir / name)
                return
            except FileNotFoundError:
                pass
        sdir.mkdir(parents=True, exist_ok=True)
        tmp = sdir / f".{FIRST_MARK}.{os.getpid()}.tmp"
        tmp.write_text(__version__ + "\n")
        os.replace(tmp, sdir / FIRST_MARK)
    except OSError:
        pass


def _config_present() -> bool:
    """¿Hay configuración de Arx que pasar? (sin crear /etc/arx: en una instalación nueva aún no existe)"""
    env = os.environ.get("ARX_CONFIG_DIR")
    return os.path.isdir(env) if env else os.path.isdir("/etc/arx")


def command() -> int:
    """`arx migrate-state` (el postinst): solo durante la instalación del paquete de Arx. W5: también en una instalación
    nueva (sin configuración aún), para dejar dicho que el primer arranque del gate es una primera vez."""
    if not in_package_transaction():
        print("arx migrate-state: only while the Arx package is being installed", file=sys.stderr)
        return 1
    note_first_start()
    if not _config_present():
        return 0
    return run()


def ensure() -> None:
    """Al arrancar un proceso de Arx como root: si esta versión aún no pasó los ficheros, lo hace ahora (una vez)."""
    try:
        if not hasattr(os, "geteuid") or os.geteuid() != 0 or done_for_this_version():
            return
        if not config.config_dir().is_dir():
            return
        if in_package_transaction():
            note_first_start()
            run()
        else:
            _write_mark()   # V4: fuera de la instalación no se migra: lo que el estricto no lee es un fichero dañado
    except Exception:  # noqa: BLE001 - nunca impide arrancar
        pass
