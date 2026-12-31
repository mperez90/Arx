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
Esto hace que el camino normal pida una cuenta y que lo demás deje rastro y aviso.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
import time

from arx import __version__, config, obstime, runcmd
from arx.i18n import tr
from arx.modules import treeops
from arx.modules import fusefence

TTL_S = 15 * 60
WHATS = ("remove", "downgrade")
_VER = re.compile(r"^[0-9][0-9A-Za-z.~+:-]{0,40}$")
_PARTS = re.compile(r"^(\d+(?:\.\d+)*)(?:(a|b|rc)(\d+))?")


# ── versiones ────────────────────────────────────────────────────────────────
def valid_version(v: str) -> bool:
    return bool(_VER.fullmatch(str(v or "")))   # fullmatch: «$» dejaba pasar un \n final (07-#5)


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
    # C2-2: con su plazo en los relojes que no mueve la pared, también firmado (si no, se alargaría a mano)
    keys = ("what", "to", "until", "by", *(("plazo",) if "plazo" in p else ()))
    body = json.dumps({k: p.get(k) for k in keys}, sort_keys=True).encode()
    return hmac.new(_key(), body, hashlib.sha256).hexdigest()


def _file_permit(now: float) -> dict | None:
    """El permiso del fichero, si sigue: solo con su plazo en los relojes que no mueve la pared («plazo», en la MAC).
    Uno sin él (de una versión anterior) o ya acabado no vale, y el fichero se quita."""
    try:   # revisión rc14 (pista D, B5): un fichero dañado no puede hacer fallar la comprobación
        p = config.read_json(_path(), {}) or {}
        if not isinstance(p, dict) or not p:
            return None
        if not obstime.alive_marked(p, ttl_max=TTL_S, now=now):
            _drop_file()
            return None
        if not p.get("mac"):
            return None
        return p if hmac.compare_digest(str(p["mac"]), _mac(p)) else None
    except (TypeError, ValueError, OSError):
        return None


def _drop_file() -> None:
    """Un permiso que ya no vale, fuera del estado (sin él, ni otra versión ni otra hora lo vuelven a leer)."""
    try:
        treeops.remove(_path())
    except OSError as e:
        from arx.modules import vitals
        vitals.swallowed("upgrade_permit._drop_file", e)


# ── conceder ─────────────────────────────────────────────────────────────────
def issue(what: str, to: str | None, creds: tuple, cfg: dict | None = None, now: float | None = None) -> tuple[bool, str]:
    """`creds`: (cuenta, clave, código) ya comprobados en la terminal con el permiso «configure»."""
    from arx.modules import selfprotect
    now = time.time() if now is None else now
    if what not in WHATS:
        return False, tr("unknown permit {w}", w=what)
    if what == "downgrade" and not (to and valid_version(to)):
        return False, tr("say the exact version:  --to 0.1.0rc13")
    if what == "downgrade" and not is_downgrade(to) and not same_version(to, __version__):
        # la misma versión que la instalada (reinstalarla aparta a Arx como una bajada) también pide este permiso
        from arx import relsig
        if not relsig.enforced():   # L3-5: con llave de mantenedor, una versión mayor SIN su firma también pide permiso
            return False, tr("{to} is not older than this Arx ({v}): upgrading needs no permit", to=to, v=__version__)
    name = creds[0]
    for_gate = dict(getattr(creds, "gate", None) or {"account": creds[0], "key": creds[1], "code": creds[2]})
    cfg = cfg if cfg is not None else config.load_config()
    extra = ""
    if for_gate.get("grant"):
        # 0.1.2 (01-H3): el permiso lo guarda el gate en su memoria, con el pase que él mismo dio a esa cuenta. Ya no
        # es un fichero firmado con un HMAC cuya llave está en secrets.json (root lo falsificaba)
        back = what == "downgrade" and selfprotect.totp_back_for(to)
        r = selfprotect.ask_relaying({"op": "permit", "grant": for_gate["grant"], "what": what,
                                  "to": to if what == "downgrade" else None,
                                  **({"pw": creds[1]} if back and len(creds) > 1 and creds[1] else {})},
                                 timeout=15) or {}
        if r.get("why") == "custody":       # hay ficheros en custodia: faltan las dos firmas, y ya se pidieron
            from arx.modules import custody
            return False, custody.hold_text(r)
        if not r.get("ok"):
            return False, tr("the gate did not take the permit ({why}): nothing was allowed", why=r.get("why") or "?")
        if what == "remove":
            extra = tr(" The self-protection window is open too, while this session lasts.")
        if isinstance(r.get("rehash"), dict):
            # la clave de esta cuenta, con el coste que esa versión lee (la propone el gate; se guarda como cualquier
            # migración de coste)
            from arx import accounts
            accounts._store_rehash(name, r["rehash"])
            extra += tr(" Your account's key is stored so that version can check it.")
        if isinstance(r.get("totp"), dict) and r["totp"]:
            # verificación de 0c8abc4: esa versión lee los secretos de los códigos de secrets.json; el gate los devolvió
            # por su socket a esta orden (la de la cuenta que firmó la bajada). Se escriben ahora, justo antes de bajar
            n = restore_totp(r["totp"])
            extra += tr(" The secrets of the accounts' codes ({n}) are back in /etc/arx/secrets.json for that "
                        "version.", n=n)
        extra += _dest_back(r.get("dest"), r.get("dest_short"))
    else:
        p = {"what": what, "to": to if what == "downgrade" else None, "until": now + TTL_S, "by": name,
             "plazo": obstime.stamp(TTL_S)}
        p["mac"] = _mac(p)
        config.write_json(_path(), p)
        # sin gate que conteste: si su fichero se deja leer (sin guarda del núcleo), los secretos vuelven igual
        kept: dict = {}
        back = what == "remove" or selfprotect.dest_back_for(to)
        codes = selfprotect.load_totp(meta=kept) if back else {}
        if what == "downgrade" and selfprotect.totp_back_for(to) and (n := restore_totp(codes)):
            extra += tr(" The secrets of the accounts' codes ({n}) are back in /etc/arx/secrets.json for that "
                        "version.", n=n)
        from arx.modules import destkeys
        sec = config.load_secrets()
        here, dest = selfprotect.dest_entries(sec), kept.get("dest") or {}
        # los que guardaba el gate y aquí no se dejan leer: se dicen por su nombre
        short = [e for e in destkeys._marked(sec) if e not in here and e not in dest] if back else []
        extra += _dest_back({e: v for e, v in dest.items() if e not in here}, short)
    detail = (tr("{by} allowed removing Arx for 15 min", by=name) if what == "remove" else
              tr("{by} allowed installing Arx {to} again for 15 min", by=name, to=to) if same_version(to, __version__)
              else tr("{by} allowed going back to Arx {to} for 15 min", by=name, to=to))
    _record("upgrade_permit", "high", detail, by=name, what=what, to=to)
    _notify("⚠ Arx: " + detail + ". " + tr("If it wasn't you, someone has that account's key and code."))
    if not for_gate.get("grant") and what == "remove" and selfprotect.settings(cfg)["enabled"]:
        r = selfprotect.ask_relaying({"op": "unlock", **for_gate, "minutes": TTL_S // 60}, timeout=15) or {}
        extra += (tr(" The self-protection window is open too, while this session lasts.") if r.get("ok") else
                  tr(" ⚠ The gate did not open the self-protection window ({why}): open it too with  sudo arx protect "
                     "unlock", why=r.get("why") or "?"))
    return True, "✓ " + detail + "." + extra + (tr(" Now:  sudo apt remove arx  (or dnf remove arx)")
                                                if what == "remove" else
                                                tr(" Now install that version with your package manager."))


def _dest_back(values, short=()) -> str:
    """Los secretos de destino que guardaba el gate (IA, bot, exportación, reputación), otra vez en secrets.json antes de
    parar o cambiar nada; lo que se dice de ello."""
    from arx.modules import destkeys
    values = values if isinstance(values, dict) else {}
    short = [str(e) for e in short or ()][:12]
    out = ""
    if values:
        try:
            back = destkeys.put_back(values)
        except OSError:
            back = False
        if back:
            out = tr(" The secrets of the destinations ({n}: AI, bot, exports) are back in /etc/arx/secrets.json.",
                     n=len(values))
        else:
            short = sorted({*short, *values})
    if short:
        out += tr(" ⚠ These are not back in /etc/arx/secrets.json yet: {n}. Do not go on: repeat this order in "
                  "a moment (and look at the free space of /etc/arx).", n=", ".join(short))
    return out


OLD_SCRYPT_N_MAX = 2 ** 15   # lo que leen las versiones anteriores a selfprotect.TOTP_IN_GATE_SINCE (64 MiB de memoria)


def downgrade_lockouts(to: str | None) -> tuple[list[str], list[str]]:
    """alta12: en una bajada a una versión que lee los secretos de los códigos de secrets.json, solo vuelve el de la
    cuenta que firma. Las demás no entran con su código: (las que pueden volver con sus 12 palabras en esa versión, las
    que no: su semilla se guardó con un coste de scrypt que esa versión no lee)."""
    from arx import accounts
    from arx.modules import selfprotect
    if not selfprotect.totp_back_for(to):
        return [], []
    d = accounts.load()["accounts"]
    live = sorted(n for n, a in d.items() if a.get("status") in ("active", "pending"))

    def readable(a: dict) -> bool:
        try:
            return int((a.get("seed") or {}).get("n") or 0) <= OLD_SCRYPT_N_MAX
        except (TypeError, ValueError, AttributeError):
            return False
    return [n for n in live if readable(d[n])], [n for n in live if not readable(d[n])]


def downgrade_notice(to: str | None, signer: str | None = None) -> str | None:
    """Lo que se dice ANTES de firmar una bajada: quién no podrá entrar en esa versión, por su nombre, y su salida. Con
    `signer` (quien firma, ya dicho), él no va entre «los demás»."""
    words, none = downgrade_lockouts(to)
    if signer:
        words, none = [n for n in words if n != signer], [n for n in none if n != signer]
    if not words and not none:
        return None
    parts = [tr("In Arx {to} only the account that signs this gets its code back.", to=to)]
    back = tr("All of them get in again with their codes when you come back to this version.")
    if words:
        parts.append(tr("The others with no code there ({names}) get back in with their 12 words:  sudo arx account "
                        "recover <name>", names=", ".join(words)))
    if none:
        parts.append(tr("{names} cannot get in there at all: their 12 words were saved with a cost Arx {to} cannot "
                        "read. If one of them signs, only that one gets in", names=", ".join(none), to=to))
    return "⚠ " + " ".join([*parts, back])


def restore_totp(held: dict) -> int:
    """Escribe en secrets.json (0600, atómico) los secretos TOTP que devolvió el gate para una bajada de versión. Lo
    que ya está para una cuenta (un alta aún sin adoptar) se queda; devuelve cuántos se escribieron."""
    good = {str(k): str(v) for k, v in (held or {}).items()
            if isinstance(k, str) and isinstance(v, str) and re.fullmatch(r"[A-Z2-7]{16,128}=*", v)}
    if not good:
        return 0
    sec = config.load_secrets()
    box = dict(sec.get("accounts_totp") or {}) if isinstance(sec.get("accounts_totp"), dict) else {}
    n = 0
    for name, secret in good.items():
        if not box.get(name):
            box[name] = secret
            n += 1
    sec["accounts_totp"] = box
    config.save_secrets(sec)
    return n


# ── comprobar (los scripts del paquete y el guardián) ────────────────────────
def _gate_permit(what: str, to: str | None, ask=None) -> tuple[bool, dict | None]:
    """(¿manda el gate?, su permiso vigente para eso). Manda si contesta y tiene cuentas en su foto: entonces la
    verdad de «este servidor se gobierna con cuentas» es suya, no de /etc/arx (revisión 0.1.2, 01-H3: borrando
    accounts.json y la marca `accounts_since`, quitar Arx no pedía nada). `ask`: a quién se pregunta (el guardián, solo
    al gate; el relevo, a su verificador; los demás, ask_relaying)."""
    from arx.modules import selfprotect
    r = (ask or selfprotect.ask_relaying)({"op": "permit_check", "what": what, "to": to})
    if not r or not r.get("accounts"):
        return False, None
    return True, r.get("permit") if isinstance(r.get("permit"), dict) else None


def governed() -> bool:
    """¿Hay cuentas, según el disco, según el gate o según lo que quedó sellado en su estado y en el registro?"""
    from arx import accounts
    return accounts.governed() or _sealed_traces()


_traces: dict = {}      # del registro sellado: quien lo va siguiendo y si ya salió un evento de cuentas (quien pregunta cada
#                         segundo solo lee lo añadido, y lo que ya dijo que sí no se vuelve a leer)
_traces_lock = threading.Lock()


def _sealed_traces() -> bool:
    """¿Dice el estado del gate (su foto, la configuración que tenía por buena) o el registro sellado que aquí hubo
    cuentas? Sin poder leer el registro no se da por que sí: un Arx roto en un servidor sin cuentas se tiene que poder
    quitar. Un borrado de Arx a medias ya comprobó su permiso al empezar (uninstall._permit)."""
    from arx import accounts
    from arx.modules import logchain, response, uninstall, vitals
    if uninstall._unfinished_by() is not None:
        return False
    path = response._incidents_path()
    with _traces_lock:
        if _traces.get("path") != str(path):
            _traces.clear()
            _traces.update(path=str(path), log=logchain.Follower(accounts.LOG_ACCOUNT_KINDS), yes=False)
        if not _traces["yes"]:
            try:
                _traces["yes"] = bool(_traces["log"].records(path))
            except Exception as e:  # noqa: BLE001 - ver arriba
                vitals.swallowed("upgrade_permit._sealed_traces", e)
        yes = _traces["yes"]
    return yes or any(t in accounts.ACCOUNT_TRACES for t in accounts.governed_traces(scope="state"))


def permitted(what: str, to: str | None = None, now: float | None = None, ask=None) -> dict | None:
    """El permiso vigente para eso exactamente, o None. Sin cuentas no hacen falta permisos (lo de siempre): {}."""
    from arx import accounts
    now = time.time() if now is None else now
    ruled, p = _gate_permit(what, to, ask) if ask is not None else _gate_permit(what, to)
    if ruled:       # 01-H3: donde el gate conoce cuentas, él dice si hay permiso (aunque en disco ya no haya cuentas)
        return p
    if accounts.gate_was_ruling() or accounts.governs_mark():
        # revisión S4: el gate mandaba y calla (lo pararon): sin él no hay permiso, se borre lo que se borre. B1: salvo
        # el permiso con el que se fue, sellado por él, y solo para la transacción que lo usó
        return left_permit(what, to, now)
    if not accounts.exist():
        # sin gate que lo diga y sin cuentas en /etc/arx: lo sellado manda igual que la marca del gate
        return left_permit(what, to, now) if _sealed_traces() else {}
    p = _file_permit(now)
    if not p or p.get("what") != what:
        return None
    if what == "remove" or (to and p.get("to") and same_version(p["to"], to)):
        return p
    return None




def _in_transaction(pid, root, born) -> bool:
    """¿Es `pid` (o uno de sus padres) el proceso `root` nacido en `born`? (la transacción de un gestor de paquetes)"""
    from arx.modules import selfprotect
    if not (isinstance(root, int) and isinstance(born, int)) or root <= 1:
        return False
    st = selfprotect._stat(root)
    if not st or st[1] != born:
        return False
    for _ in range(ASK_DEPTH):
        if pid == root:
            return True
        st = selfprotect._stat(pid) if isinstance(pid, int) else None
        if not st or st[0] <= 1:
            return False
        pid = st[0]
    return False


def left_permit(what: str, to: str | None, now: float) -> dict | None:
    """B1: sin gate, el permiso con el que el gate se fue (lo selló al irse, GateStopPolicy._note_left), si es para
    esto, sigue vigente, el gate de verdad no está y quien pregunta es de la misma transacción que lo usó (un hijo de su
    gestor de paquetes): el preinst (o el %pre) de la versión anterior, que pregunta al Arx instalado después de que
    su prerm apartara al gate. Para cualquier otro, nada (como siempre sin gate: negado)."""
    from arx.modules import selfprotect
    try:
        verdict, body = selfprotect._state_at_start()
        mark = body.get("reseal") if verdict in ("ok", "plain") else None
        left = mark.get("left") if isinstance(mark, dict) else None
        if not isinstance(left, dict) or left.get("what") != what or now >= float(left.get("until") or 0):
            return None
        if what == "downgrade" and not (to and left.get("to") and same_version(str(left["to"]), str(to))):
            return None
        via = left.get("via") if isinstance(left.get("via"), list) and len(left["via"]) == 2 else [None, None]
        if not _in_transaction(os.getpid(), via[0], via[1]) or not selfprotect.gate_absent():
            return None
    except Exception:  # noqa: BLE001 - sin poder comprobarlo, no hay permiso
        return None
    return {"what": what, "to": left.get("to"), "by": left.get("by"), "used_at": left.get("at"), "gate": True,
            "left": True}


def refused_here() -> bool:
    """B1: ¿el prerm de esta misma transacción no consiguió apartar a Arx (el gate no se fue)? Entonces la versión
    anterior no se instala (dpkg sigue tras un prerm que falla si el de la nueva acepta «failed-upgrade»: su preinst,
    que pregunta aquí, es quien lo para). Lo dice el gate, que lo anotó en su conjunto (mark_refused): ningún fichero
    que se escriba sin él. Sin respuesta de un gate que sigue vivo, se niega; sin gate, no hay nada que negar."""
    from arx.modules import selfprotect
    st = selfprotect.ask_gate({"op": "status"}, timeout=5.0)
    if not isinstance(st, dict):
        return not selfprotect.gate_absent()
    got = st.get("downgrade_refused")
    if not (isinstance(got, list) and len(got) == 2):
        return False
    return _in_transaction(os.getpid(), got[0], got[1])


def mark_refused() -> bool:
    """B1: el prerm de esta transacción no apartó a Arx: que lo anote el gate (selfprotect.Keeper._downgrade_refused)."""
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": "downgrade_refused"}, timeout=5.0)
    return bool(isinstance(r, dict) and r.get("ok"))


def genuine(path: str | None, version: str | None) -> tuple[bool, str]:
    """0.1.2 · lim-confianza (L3-4, L3-5): ¿el paquete de Arx que se va a instalar es uno que firmó el mantenedor (su
    declaración de publicación, relsig)? (True, «») si lo es o si este Arx aún no trae ninguna llave de mantenedor (lo
    de antes); (False, por qué) si no. Se decide aquí, en local y sin preguntar a nadie: ralentizar Arx o el gate no
    cambia la respuesta."""
    from arx import relsig
    if not relsig.enforced():
        return True, ""
    if not path:
        return False, "no package file to check"
    st = relsig.embedded(path) if pkg_kind(path) == "deb" else None
    if st is None:
        st = relsig.statement_for(version or "")
    if st is None:
        return False, "no release statement for that version"
    return relsig.verify_package(path, st[0], st[1], version=version)


def check(what: str, to: str | None = None, now: float | None = None,
          background: bool = False, path: str | None = None, ask=None, quiet: bool = False) -> tuple[bool, str]:
    """Para los scripts del paquete. «upgrade» a una versión menor cuenta como bajar de versión. Con cuentas, lo que no
    se entiende (una versión vacía o rara) se niega: falla cerrado (revisión rc14, pista D).

    `background` (el CLI `--check`, lo que llaman dpkg-guard y los scripts del paquete): el aviso sale aparte y la
    decisión vuelve enseguida. Revisión 0.1.2, S-H3: el aviso iba antes del «negado», con 20 s de presupuesto, y el
    paquete da 20 s a toda la consulta; con un webhook que acepta y no contesta (o un DNS lento, o la salida retenida),
    el tope se agotaba y el «no contesta» dejaba bajar de versión sin permiso.

    `quiet`: la misma pregunta otra vez (el guardián o el vigía del DNS, que vuelven a decidir cada segundo mientras
    systemd espera a que paren): la negativa ya se apuntó y se avisó la primera vez; ahora solo se decide."""
    try:
        if what == "upgrade":
            if (not to or not valid_version(to)) and governed():
                _record("upgrade_refused", "high", tr("package: a version Arx cannot read ({to}): refused",
                                                      to=str(to)[:60]), what=what)
                return False, tr("arx: the package version cannot be read ({to}): refused", to=str(to)[:60])
            if not to or not valid_version(to):
                return True, ""
            if not is_downgrade(to) and not same_version(to, __version__):
                # L3-5: una versión mayor ya no pasa por serlo: tiene que ser una que firmó el mantenedor. Si no, es
                # como bajar de versión (una cuenta la permite, para esa versión exacta); sin cuentas, pasa con aviso
                ok, why = genuine(path, to)
                if ok:
                    return True, ""
                detail = tr("an Arx package {to} that the maintainer did not sign is being installed ({why})",
                            to=to, why=why)
                _record("upgrade_unsigned", "crit", detail, what="upgrade", to=to)
                _say("🚨 Arx: " + detail + ".", background)
                if not governed():
                    return _root_permit(to, now, background)
                return _check("downgrade", to, now, background, unsigned=True, ask=ask, quiet=quiet)
            what = "downgrade"
        return _check(what, to, now, background, ask=ask, quiet=quiet)
    except Exception as e:  # noqa: BLE001 - un fallo de Arx aquí niega (3), no deja pasar
        return False, tr("arx: the permit could not be checked ({name}): refused", name=type(e).__name__)


def _root_permit(to: str, now: float | None, background: bool) -> tuple[bool, str]:
    """Revisión M5: sin cuentas, una versión mayor que el mantenedor no firmó ya no pasa con un aviso (unattended-upgrades
    la instalaría sola desde un GitHub comprometido): hace falta que root la permita a mano, esa versión, 15 min."""
    now = time.time() if now is None else now
    p = _file_permit(now)
    if p and p.get("what") == "upgrade_unsigned" and p.get("to") and same_version(p["to"], to):
        if not p.get("used_at"):
            used = tr("an Arx {to} that the maintainer did not sign is being installed with the permit root gave",
                      to=to)
            _record("upgrade_permit_used", "high", used, what="upgrade_unsigned", to=to, by=p.get("by"))
            _say("⚠ Arx: " + used + ".", background)
            try:
                config.write_json(_path(), {**p, "used_at": now})
            except OSError:
                pass
        return True, ""
    detail = tr("someone tried to install an Arx {to} that the maintainer did not sign, without a permit", to=to)
    _record("upgrade_refused", "high", detail, what="upgrade_unsigned", to=to)
    return False, tr("arx: {d}. If you really want it, as root (15 min):  sudo arx authorize-upgrade --to {to}",
                     d=detail, to=to)


def issue_root_unsigned(to: str, now: float | None = None) -> tuple[bool, str]:
    """Sin cuentas: root permite instalar ESA versión no firmada (revisión M5)."""
    now = time.time() if now is None else now
    p = {"what": "upgrade_unsigned", "to": to, "until": now + TTL_S, "by": "root", "plazo": obstime.stamp(TTL_S)}
    p["mac"] = _mac(p)
    config.write_json(_path(), p)
    detail = tr("root allowed installing Arx {to}, which the maintainer did not sign, for 15 min", to=to)
    _record("upgrade_permit", "high", detail, by="root", what="upgrade_unsigned", to=to)
    _notify("⚠ Arx: " + detail + ".")
    return True, detail


def _check(what: str, to: str | None, now: float | None, background: bool = False,
           unsigned: bool = False, ask=None, quiet: bool = False) -> tuple[bool, str]:
    if what not in WHATS:
        return False, tr("unknown permit {w}", w=what)
    if what == "downgrade" and refused_here():
        return False, tr("arx: Arx did not get out of the way for this downgrade (the reason is above): nothing was "
                         "replaced")
    p = permitted(what, to, now, ask) if ask is not None else permitted(what, to, now)
    # el uso lo anota y lo avisa el gate, con quién preguntó. «counted»: esta pregunta es ese uso (la del paquete), y se
    # avisa además desde aquí, porque quitar Arx para al guardián enseguida y lo del gate podría no llegar a salir. La de
    # quien mira a mano no lo es: el permiso está, y no hay uso que decir
    if p and p.get("counted") is False:
        return True, ""

    if p is not None:
        if p and not p.get("used_at"):   # con cuentas: el uso, apuntado y avisado UNA vez (un permiso falsificado no
            used = (tr("Arx is being removed with the permit of {by}", by=p.get("by")) if what == "remove" else  # pasa
                    tr("Arx {to} is being installed again with the permit of {by}", to=to, by=p.get("by"))
                    if to and same_version(to, __version__) else   # en silencio)
                    tr("Arx is going back to {to} with the permit of {by}", to=to, by=p.get("by")))
            _record("upgrade_permit_used", "high", used, what=what, to=to, by=p.get("by"))
            _say("⚠ Arx: " + used + ".", background)
            try:   # el prerm, el preinst, el gancho de dpkg y el guardián lo comprueban: un aviso, no cuatro
                if not p.get("gate"):          # el del gate ya lo apunta él
                    config.write_json(_path(), {**p, "used_at": time.time() if now is None else now})
            except OSError:
                pass
        return True, ""
    detail = (tr("someone tried to remove Arx without a permit") if what == "remove" else
              tr("someone tried to install an Arx {to} that the maintainer did not sign, without a permit", to=to)
              if unsigned else tr("someone tried to install Arx {to} again without a permit", to=to)
              if to and same_version(to, __version__) else tr("someone tried to take Arx back to {to} without a permit",
                                                              to=to))
    if not quiet:
        _record("upgrade_refused", "high", detail, what=what, to=to)
        _say("🚨 Arx: " + detail + ".", background)
    from arx import accounts
    silent = accounts.gate_silent() or not accounts.governed()
    if silent and _gate_without_accounts(what, to, ask):
        if accounts.exist():
            return False, tr("arx: {d}. Arx's gate answers, but it has not taken this server's accounts, and without them "
                             "nobody gives a permit: start it again (sudo systemctl restart arx-gate) and ask for the "
                             "permit again", d=detail)
        return False, tr("arx: {d}. Arx's gate answers, but it has no accounts and this server had them, and without them "
                         "nobody gives a permit. Get them back with  sudo arx setup  (it asks for the 12 words of the "
                         "superadmin, or says how to start over) and ask for the permit again", d=detail)
    if _gate_of_before(what, to, ask):
        return False, tr("arx: {d}. The gate that is running is the one of the version before, and it cannot say whether "
                         "there is a permit: finish the update first ({cmd}) and ask for the permit again", d=detail,
                         cmd="sudo arx protect unlock && sudo systemctl restart arx-gate")
    if silent:
        return False, tr("arx: {d}. Arx's gate is not answering, and it is the one that holds the permits: fix it "
                         "({cmd}) and ask for the permit again", d=detail, cmd=accounts.gate_fix())
    how = "--remove" if what == "remove" else f"--to {to}"
    return False, tr("arx: {d}. An account with «configure» allows it for 15 min:  sudo arx authorize-upgrade {how}",
                     d=detail, how=how)


def _gate_without_accounts(what: str, to: str | None, ask=None) -> bool:
    """¿Contesta el gate, y lo que dice es que no tiene cuentas? (no es que calle: arrancarlo no lo arregla)"""
    from arx.modules import selfprotect
    r = (ask or selfprotect.ask_relaying)({"op": "permit_check", "what": what, "to": to})
    return isinstance(r, dict) and r.get("accounts") is False


def _gate_of_before(what: str, to: str | None, ask=None) -> bool:
    """¿Contesta el gate a su estado y a esto no? Es el de la versión anterior con el paquete ya cambiado: lo que tenía
    por cargar para contestar ya no está en el archivo (gaterelay.hold_archive, en los de ahora). Se arregla
    acabando la actualización, no con otro permiso."""
    from arx.modules import selfprotect
    if ask is not None or selfprotect.ask_relaying({"op": "permit_check", "what": what, "to": to}) is not None:
        return False
    return isinstance(selfprotect.ask_gate({"op": "status"}, timeout=5.0), dict)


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
# ── una sola lectura de cada paquete (revisión gatepin N4) ─────────────────────
SNAP_MAX = 512 * 1024 * 1024
SNAPS_KEPT = 8
_snaps: dict = {}           # identidad del fichero leído → Snap
_snap_paths: dict = {}      # ruta de la copia → Snap
F_ADD_SEALS, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW, F_SEAL_WRITE = 1033, 1, 2, 4, 8


class Snap:
    """Los bytes de un paquete leídos una vez por un descriptor: en Linux, en un memfd sellado (nadie los cambia
    después, tampoco root); `path` es la ruta con que lo leen la firma (relsig), la versión y el resumen del programa
    que espera el relevo, así que todos ven los mismos bytes."""

    def __init__(self, orig: str, data: bytes):
        self.orig = orig
        self.kind = "deb" if orig.endswith(".deb") or data[:8] == b"!<arch>\n" else "rpm"
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.fd = None
        if hasattr(os, "memfd_create"):
            import fcntl
            fd = os.memfd_create("arx-package", os.MFD_CLOEXEC | getattr(os, "MFD_ALLOW_SEALING", 2))
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            fcntl.fcntl(fd, getattr(fcntl, "F_ADD_SEALS", F_ADD_SEALS),
                        F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL)
            self.fd = fd
            # la propia tabla de descriptores: abrirla no pide acceso de traza a nadie (el guardián está guardado contra
            # eso); a un hijo se le pasa el descriptor (pass_fds) y lo abre por la misma ruta
            self.path = f"/proc/self/fd/{fd}"
        else:   # fuera de Linux (las pruebas): una copia aparte, de solo lectura; se borra al desalojarla o al salir
            import tempfile
            d = tempfile.mkdtemp(prefix="arx-package-")
            self.path = os.path.join(d, os.path.basename(orig))
            with open(self.path, "wb") as f:
                f.write(data)
            os.chmod(self.path, 0o400)

    def close(self) -> None:
        """Suelta la copia: el memfd, o el fichero aparte y su directorio (revisión R7: no deja nada en el temporal)."""
        import contextlib
        if self.fd is not None:
            with contextlib.suppress(OSError):
                os.close(self.fd)
            self.fd = None
        elif self.path and os.path.basename(os.path.dirname(self.path)).startswith("arx-package-"):
            treeops.rmtree(os.path.dirname(self.path), ignore_errors=True)
        self.path = ""


def forget_snapshots() -> None:
    """Suelta todas las copias (al salir del proceso, y en las pruebas)."""
    while _snaps:
        _snaps.pop(next(iter(_snaps))).close()
    _snap_paths.clear()


__import__("atexit").register(forget_snapshots)


def snapshot(path: str) -> Snap | None:
    """La copia de una sola lectura de `path` (la misma mientras el fichero no cambie), o None si no es un fichero
    normal, es demasiado grande o no se puede leer."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) |
                     getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > SNAP_MAX:
            return None
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        if key in _snaps:
            return _snaps[key]
        chunks, total = [], 0
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            total += len(b)
            if total > SNAP_MAX:
                return None
            chunks.append(b)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        snap = Snap(path, b"".join(chunks))
    except OSError:
        return None
    _snaps[key] = snap
    _snap_paths[snap.path] = snap
    while len(_snaps) > SNAPS_KEPT:
        old = _snaps.pop(next(iter(_snaps)))
        _snap_paths.pop(old.path, None)
        old.close()
    return snap


def snap_of(path: str | None) -> Snap | None:
    return _snap_paths.get(path) if path else None


def pkg_kind(path: str) -> str:
    """«deb» o «rpm», de la copia o del nombre."""
    snap = snap_of(path)
    return snap.kind if snap else ("deb" if path.endswith(".deb") else "rpm")


MANAGER_BINS = ("/usr/bin/dpkg", "/usr/bin/rpm", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/microdnf",
                "/usr/bin/dnf5", "/usr/bin/dnf5daemon-server", "/usr/libexec/packagekitd",
                "/usr/lib/packagekit/packagekitd")
MANAGER_SCRIPTS = ("/usr/bin/dnf", "/usr/bin/dnf-3", "/usr/bin/dnf4", "/usr/bin/yum", "/usr/bin/dnf-automatic",
                   "/usr/bin/unattended-upgrade", "/usr/bin/unattended-upgrades")


def _manager_idents() -> set:
    out = set()
    for p in MANAGER_BINS + MANAGER_SCRIPTS:
        try:
            st = os.stat(p)
        except OSError:
            continue
        out.add((st.st_dev, st.st_ino))
    return out


def _real_manager(proc: str, pid: str, argv: list[str], idents: set | None = None) -> bool:
    """¿Es un gestor de paquetes de verdad? Su ejecutable es, por inodo, uno de los del sistema (dpkg, rpm, apt…); o,
    los que son scripts de Python (dnf, yum, unattended-upgrade), el script del sistema por inodo. Revisión gatepin N4:
    no por el nombre en sus argumentos (cualquiera se llama dpkg)."""
    idents = _manager_idents() if idents is None else idents
    try:
        st = fusefence.proc_stat(f"{proc}/{pid}/exe")
    except OSError:
        return False
    if (st.st_dev, st.st_ino) in idents:
        return True
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        return False
    if not os.path.basename(exe).startswith(("python", "platform-python")):
        return False
    script = next((a for a in argv[1:4] if a.startswith("/")), None)
    if not script:
        return False
    try:
        s2 = fusefence.proc_stat(script)
    except OSError:
        return False
    return (s2.st_dev, s2.st_ino) in idents


ASK_DEPTH = 16   # la orden, su `timeout`, la shell del script del paquete, dpkg o rpm… con margen


def asking_manager(pid, proc: str = "/proc") -> tuple[str, int] | None:
    """(ruta, pid) del gestor de paquetes de verdad (_real_manager) que lanzó a ese proceso, subiendo por sus padres: los
    scripts del paquete y el gancho de dpkg preguntan desde un hijo suyo. None si no lo lanzó ninguno."""
    from arx.modules import selfprotect
    idents = None
    for _ in range(ASK_DEPTH):
        if not isinstance(pid, int) or pid <= 1:
            return None
        got = selfprotect._exe_argv(pid)
        if got is not None:
            idents = _manager_idents() if idents is None else idents
            if _real_manager(proc, str(pid), got[1], idents):
                exe = got[0]
                if os.path.basename(exe).startswith(("python", "platform-python")):
                    exe = next((a for a in got[1][1:4] if a.startswith("/")), exe)
                return exe[:120], pid
        st = selfprotect._stat(pid)
        pid = st[0] if st else None
    return None


def _package_version(path: str, run=None) -> str | None:
    import subprocess
    run = run or runcmd.run
    cmd = (["dpkg-deb", "-f", path, "Version"] if pkg_kind(path) == "deb" else
           ["rpm", "-qp", "--nosignature", "--nodigest", "--qf", "%{VERSION}-%{RELEASE}", path])
    snap = snap_of(path)
    extra = {"pass_fds": (snap.fd,)} if snap is not None and snap.fd is not None else {}
    try:
        r = run(cmd, capture_output=True, text=True, timeout=10, **extra)
    except (OSError, subprocess.TimeoutExpired):
        return None
    v = (r.stdout or "").strip()
    return v if r.returncode == 0 and valid_version(v) else None


MAX_PACKAGES = 64


def transaction_packages(proc: str = "/proc", run=None, strict: bool = False) -> list[tuple[str, str]]:
    """L3-5: como transaction_targets, con la ruta de cada paquete: [(ruta, versión)] (ruta None si no se sabe)."""
    return [(None, x) if isinstance(x, str) else tuple(x)
            for x in transaction_targets(proc, run, strict, with_paths=True)]


def asking_packages(proc: str = "/proc", run=None) -> list[tuple[str, str]]:
    """[(ruta, versión)] de los paquetes de Arx que tiene abiertos quien instala, aunque su programa no sea de los gestores
    conocidos (uno que usa la biblioteca de rpm): el más cercano de los padres de esta orden que tenga alguno. Uno que no
    se puede leer es ValueError, como en `transaction_targets`."""
    from arx.modules import selfprotect
    pid = os.getppid()
    for _ in range(ASK_DEPTH):
        if pid <= 1:
            break
        paths = set()
        try:
            fds = os.listdir(f"{proc}/{pid}/fd")
        except OSError:
            fds = []
        for fd in fds[:4096]:
            try:
                t = os.readlink(f"{proc}/{pid}/fd/{fd}")
            except OSError:
                continue
            if t.startswith("/") and selfprotect.arx_package_file(t):
                paths.add(t)
        if len(paths) > MAX_PACKAGES:
            raise ValueError("too many packages")
        if paths:
            out = []
            for path in sorted(paths):
                snap = snapshot(path)
                v = _package_version(snap.path, run) if snap else None
                if not v:
                    raise ValueError("unreadable package")
                out.append((snap.path, v))
            return out
        st = selfprotect._stat(pid)
        pid = st[0] if st else 0
    return []


def transaction_targets(proc: str = "/proc", run=None, strict: bool = False, with_paths: bool = False) -> list:
    """Las versiones de Arx que instalan los gestores de paquetes que corren ahora (de sus argumentos y de los
    paquetes que tienen abiertos), leídas del paquete y no de su nombre. `strict` (el guardián): un paquete de Arx que
    no se puede leer, o más de MAX_PACKAGES, es un error (falla cerrado; antes se miraban solo los 8 primeros).
    Revisión gatepin N4: solo de gestores de verdad (por el inodo de su ejecutable), y cada paquete se lee una vez:
    con `with_paths`, la ruta es la de esa copia (snapshot), la misma para su firma y para el resumen del programa."""
    import os

    from arx.modules import selfprotect
    paths = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return []
    idents = None
    for p in pids:
        try:
            with open(f"{proc}/{p}/cmdline", "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if not argv or not selfprotect._named_manager(argv):
            continue
        idents = _manager_idents() if idents is None else idents
        if not _real_manager(proc, p, argv, idents):
            continue
        named, _others, whole = selfprotect.order_packages(proc, p, argv)   # por lo que dicen dentro, no por su nombre
        if strict and not whole:
            raise ValueError("too many packages")
        paths.update(named)
        try:
            fds = os.listdir(f"{proc}/{p}/fd")
        except OSError:
            fds = []
        for fd in fds[:4096]:
            try:
                t = os.readlink(f"{proc}/{p}/fd/{fd}")
            except OSError:
                continue
            if t.startswith("/") and selfprotect.arx_package_file(t):
                paths.add(t)
    if strict and len(paths) > MAX_PACKAGES:
        raise ValueError("too many packages")
    out = []
    for path in sorted(paths)[:MAX_PACKAGES]:
        snap = snapshot(path)
        v = _package_version(snap.path, run) if snap else None
        if v:
            out.append((snap.path, v) if with_paths else v)
        elif strict:
            raise ValueError("unreadable package")
    return out
