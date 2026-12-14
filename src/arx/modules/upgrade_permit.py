"""Arx · upgrade_permit: bajar de versión o desinstalar Arx, solo con permiso de una cuenta (rc14).

Actualizar a una versión MAYOR no pide nada: es lo que tiene que pasar. Bajar de versión o quitar Arx sí, porque es la
forma de librarse de él sin parar el servicio a mano:

  sudo arx authorize-upgrade --to 0.1.0rc13      (o --remove)

pide una cuenta con el permiso «configure», su clave y su código, y deja un permiso de 15 minutos para ESO y nada
más (esa versión exacta, o quitarlo), firmado con HMAC (la llave, en secrets.json). Para quitarlo con la autoprotección
puesta, la misma cuenta abre además la ventana del gate.

Lo comprueban:
  · los scripts del paquete (.deb y .rpm, desde 0.1.0): `arx authorize-upgrade --check upgrade --to <versión>` antes de
    reemplazar Arx y `--check remove` antes de quitarlo; sin permiso, la operación se aborta, se apunta y se avisa;
  · el guardián con la autoprotección: no acepta pararse para una transacción que instala una versión MENOR de Arx sin
    permiso para esa versión, también si el paquete es anterior a 0.1.0 y no sabe nada de permisos.

Cada uso de un permiso se apunta en el registro sellado y se avisa por todos los canales, con la cuenta que lo dio.
Límite honesto: root tiene la última palabra sobre su servidor (puede leer la llave, arrancar otro sistema o forzar
dpkg sin scripts). Esto hace que el camino normal pida una cuenta y que lo demás deje rastro y aviso.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time

from arx import __version__, config
from arx.i18n import tr

TTL_S = 15 * 60
WHATS = ("remove", "downgrade")
_VER = re.compile(r"^[0-9][0-9A-Za-z.~+:-]{0,40}$")
_PARTS = re.compile(r"^(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?")


# ── versiones ────────────────────────────────────────────────────────────────
def valid_version(v: str) -> bool:
    return bool(_VER.match(str(v or "")))


def version_key(v: str) -> tuple:
    """0.0.9.2 < 0.1.0rc1 < 0.1.0rc13 < 0.1.0. Acepta la de Arx (0.1.0rc13), la de Debian (0.1.0~rc13) y la de RPM
    con su Release (0.1.0-0.rc13 una candidata, 0.1.0-1 la final)."""
    s = str(v or "").strip().split(":", 1)[-1]
    if "-" in s:
        base, rel = s.split("-", 1)
        pre = re.match(r"^0\.((?:a|b|rc)\d+)", rel)
        s = base + (pre.group(1) if pre else "")
    s = s.replace("~", "")
    m = _PARTS.match(s)
    if not m:
        return (-1,)
    nums = tuple(int(x) for x in m.group(1).split("."))[:6]
    nums += (0,) * (6 - len(nums))
    pre = ({"a": 0, "b": 1, "rc": 2}[m.group(2)], int(m.group(3))) if m.group(2) else (3, 0)
    return nums + pre


def is_downgrade(to: str, current: str | None = None) -> bool:
    return version_key(to) < version_key(current or __version__)


def same_version(a: str, b: str) -> bool:
    return version_key(a) == version_key(b)


# ── el permiso sin gate: un fichero firmado ──────────────────────────────────
def _path():
    return config.state_dir() / "upgrade-permit.json"


def _key() -> bytes:
    sec = config.load_secrets()
    k = sec.get("permit_key")
    if not k:
        k = secrets.token_hex(32)
        sec["permit_key"] = k
        config.save_secrets(sec)
    return bytes.fromhex(k)


def _mac(p: dict) -> str:
    body = json.dumps({k: p.get(k) for k in ("what", "to", "until", "by")}, sort_keys=True).encode()
    return hmac.new(_key(), body, hashlib.sha256).hexdigest()


def _file_permit(now: float) -> dict | None:
    try:   # revisión rc14 (pista D, B5): un fichero dañado no puede hacer fallar la comprobación
        p = config.read_json(_path(), {}) or {}
        if not isinstance(p, dict) or not p.get("mac") or float(p.get("until") or 0) <= now:
            return None
        return p if hmac.compare_digest(str(p["mac"]), _mac(p)) else None
    except (TypeError, ValueError, OSError):
        return None


# ── conceder ─────────────────────────────────────────────────────────────────
def issue(what: str, to: str | None, creds: tuple, cfg: dict | None = None, now: float | None = None) -> tuple[bool, str]:
    """`creds`: (cuenta, clave, código) ya comprobados en la terminal con el permiso «configure»."""
    from arx.modules import selfprotect
    now = time.time() if now is None else now
    if what not in WHATS:
        return False, tr("unknown permit {w}", w=what)
    if what == "downgrade" and not (to and valid_version(to)):
        return False, tr("say the exact version:  --to 0.1.0rc13")
    if what == "downgrade" and not is_downgrade(to):
        return False, tr("{to} is not older than this Arx ({v}): upgrading needs no permit", to=to, v=__version__)
    name, key, code = creds
    cfg = cfg if cfg is not None else config.load_config()
    p = {"what": what, "to": to if what == "downgrade" else None, "until": now + TTL_S, "by": name}
    p["mac"] = _mac(p)
    config.write_json(_path(), p)
    detail = (tr("{by} allowed removing Arx for 15 min", by=name) if what == "remove" else
              tr("{by} allowed going back to Arx {to} for 15 min", by=name, to=to))
    _record("upgrade_permit", "high", detail, by=name, what=what, to=to)
    _notify("⚠ Arx: " + detail + ". " + tr("If it wasn't you, someone has that account's key and code."))
    extra = ""
    if what == "remove" and selfprotect.settings(cfg)["enabled"]:   # quitarlo pasa por parar el servicio
        r = selfprotect.ask_gate({"op": "unlock", "account": name, "key": key, "code": code,
                                  "minutes": TTL_S // 60}, timeout=15) or {}
        extra = (tr(" The self-protection window is open too.") if r.get("ok") else
                 tr(" ⚠ The gate did not open the self-protection window ({why}): open it too with  sudo arx protect "
                    "unlock", why=r.get("why") or "?"))
    return True, "✓ " + detail + "." + extra + (tr(" Now:  sudo apt remove arx  (or dnf remove arx)")
                                                if what == "remove" else
                                                tr(" Now install that version with your package manager."))


# ── comprobar (los scripts del paquete y el guardián) ────────────────────────
def permitted(what: str, to: str | None = None, now: float | None = None) -> dict | None:
    """El permiso vigente para eso exactamente, o None. Sin cuentas no hacen falta permisos (lo de siempre): {}."""
    from arx import accounts
    now = time.time() if now is None else now
    if not accounts.exist():
        return {}
    p = _file_permit(now)
    if not p or p.get("what") != what:
        return None
    if what == "remove" or (to and p.get("to") and same_version(p["to"], to)):
        return p
    return None


def check(what: str, to: str | None = None, now: float | None = None,
          background: bool = False) -> tuple[bool, str]:
    """Para los scripts del paquete. «upgrade» a una versión menor cuenta como bajar de versión. Con cuentas, lo que no
    se entiende (una versión vacía o rara) se niega: falla cerrado (revisión rc14, pista D).

    `background` (el CLI `--check`, lo que llaman dpkg-guard y los scripts del paquete): el aviso sale aparte y la
    decisión vuelve enseguida. Revisión 0.1.2, S-H3: el aviso iba antes del «negado», con 20 s de presupuesto, y el
    paquete da 20 s a toda la consulta; con un webhook que acepta y no contesta (o un DNS lento, o la salida retenida),
    el tope se agotaba y el «no contesta» dejaba bajar de versión sin permiso."""
    from arx import accounts
    try:
        if what == "upgrade":
            if (not to or not valid_version(to)) and accounts.exist():
                _record("upgrade_refused", "high", tr("package: a version Arx cannot read ({to}): refused",
                                                      to=str(to)[:60]), what=what)
                return False, tr("arx: the package version cannot be read ({to}): refused", to=str(to)[:60])
            if not to or not valid_version(to) or not is_downgrade(to):
                return True, ""
            what = "downgrade"
        return _check(what, to, now, background)
    except Exception as e:  # noqa: BLE001 - un fallo de Arx aquí niega (3), no deja pasar
        return False, tr("arx: the permit could not be checked ({name}): refused", name=type(e).__name__)


def _check(what: str, to: str | None, now: float | None, background: bool = False) -> tuple[bool, str]:
    if what not in WHATS:
        return False, tr("unknown permit {w}", w=what)
    p = permitted(what, to, now)
    if p is not None:
        if p and not p.get("used_at"):   # con cuentas: el uso, apuntado y avisado UNA vez (un permiso falsificado no
            used = (tr("Arx is being removed with the permit of {by}", by=p.get("by")) if what == "remove" else  # pasa
                    tr("Arx is going back to {to} with the permit of {by}", to=to, by=p.get("by")))  # en silencio)
            _record("upgrade_permit_used", "high", used, what=what, to=to, by=p.get("by"))
            _say("⚠ Arx: " + used + ".", background)
            try:   # el prerm, el preinst, el gancho de dpkg y el guardián lo comprueban: un aviso, no cuatro
                config.write_json(_path(), {**p, "used_at": time.time() if now is None else now})
            except OSError:
                pass
        return True, ""
    detail = (tr("someone tried to remove Arx without a permit") if what == "remove" else
              tr("someone tried to take Arx back to {to} without a permit", to=to))
    _record("upgrade_refused", "high", detail, what=what, to=to)
    _say("🚨 Arx: " + detail + ".", background)
    how = "--remove" if what == "remove" else f"--to {to}"
    return False, tr("arx: {d}. An account with «configure» allows it for 15 min:  sudo arx authorize-upgrade {how}",
                     d=detail, how=how)


def _record(kind: str, sev: str, detail: str, **extra) -> None:
    try:
        from arx.modules import response
        response.record({"kind": kind, "sev": sev, "detail": detail[:400], **extra})
    except Exception:  # noqa: BLE001 - el registro no decide
        pass


def _say(text: str, background: bool) -> None:
    if background and _detached(lambda: _notify(text)):
        return
    _notify(text)


def _detached(fn) -> bool:
    """fn en un proceso nieto, en su propia sesión y sin los descriptores de quien llama: dpkg (o una tubería que lee
    la salida) no espera a que acabe, y el `timeout` del paquete no lo mata con la orden. True si se lanzó."""
    try:
        pid = os.fork()
    except OSError:
        return False
    if pid:
        try:
            os.waitpid(pid, 0)          # el hijo intermedio sale enseguida: sin zombis
        except ChildProcessError:
            pass
        return True
    try:
        os.setsid()
        if os.fork():
            os._exit(0)
        devnull = os.open(os.devnull, os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
        os.closerange(3, 1024)
        fn()
    except BaseException:  # noqa: BLE001 - el nieto nunca vuelve al código de quien llama
        pass
    finally:
        os._exit(0)


def _notify(text: str) -> None:
    try:
        from arx import notify
        notify.send(text, config.load_config(), budget_s=20)
    except Exception:  # noqa: BLE001
        pass


# ── lo que instala una transacción de paquetes en curso (para el guardián) ───
def _package_version(path: str, run=None) -> str | None:
    import subprocess
    run = run or subprocess.run
    cmd = (["dpkg-deb", "-f", path, "Version"] if path.endswith(".deb") else
           ["rpm", "-qp", "--nosignature", "--nodigest", "--qf", "%{VERSION}-%{RELEASE}", path])
    try:
        r = run(cmd, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    v = (r.stdout or "").strip()
    return v if r.returncode == 0 and valid_version(v) else None


MAX_PACKAGES = 64


def transaction_targets(proc: str = "/proc", run=None, strict: bool = False) -> list[str]:
    """Las versiones de Arx que instalan los gestores de paquetes que corren ahora (de sus argumentos y de los
    paquetes que tienen abiertos), leídas del paquete y no de su nombre. `strict` (el guardián): un paquete de Arx que
    no se puede leer, o más de MAX_PACKAGES, es un error (falla cerrado; antes se miraban solo los 8 primeros)."""
    import os

    from arx.modules import selfprotect
    paths = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return []
    for p in pids:
        try:
            with open(f"{proc}/{p}/cmdline", "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if not argv or not {os.path.basename(a) for a in argv[:2]} & set(selfprotect.PKG_TOOLS):
            continue
        cwd = None
        for a in argv[1:]:
            if selfprotect._PKG_FILE.match(os.path.basename(a)):
                if not a.startswith("/"):
                    try:
                        cwd = cwd or os.readlink(f"{proc}/{p}/cwd")
                    except OSError:
                        continue
                    a = os.path.join(cwd, a)
                paths.add(a)
        try:
            fds = os.listdir(f"{proc}/{p}/fd")
        except OSError:
            fds = []
        for fd in fds[:4096]:
            try:
                t = os.readlink(f"{proc}/{p}/fd/{fd}")
            except OSError:
                continue
            if t.startswith("/") and selfprotect._PKG_FILE.match(os.path.basename(t)):
                paths.add(t)
    if strict and len(paths) > MAX_PACKAGES:
        raise ValueError("too many packages")
    out = []
    for path in sorted(paths)[:MAX_PACKAGES]:
        v = _package_version(path, run)
        if v:
            out.append(v)
        elif strict:
            raise ValueError("unreadable package")
    return out
