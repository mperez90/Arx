"""Arx · response · accounts_lock: bloquear y desbloquear cuentas, sus sesiones y lo que quedó huérfano (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import contextlib
import glob
import os
import re
import signal
import subprocess
import time
from datetime import datetime, timedelta

from arx import config, memo, runcmd, statefile
from arx.i18n import tr
from arx.modules import admins, procsig, selfnet, statsig, vitals
from arx.redact import printable
from arx.modules.response import _base, actors, actuators, blocking, confinement, ending, findings_store, freezer, identity, intents, nft, policy, tier1, tier2
from arx.textio import textlines


SHADOW_PATH = "/etc/shadow"


def _shadow_entry(user: str) -> list[str] | None:
    """Campos de la cuenta en /etc/shadow. None si no se puede leer."""
    try:
        with open(SHADOW_PATH, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                fields = line.rstrip("\n").split(":")
                if fields[0] == user and len(fields) >= 8:
                    return fields
    except OSError:
        pass
    return None


# Revisión independiente (7d): lo que Arx deja en el sistema y sobrevive a un reinicio, sin registro (el servicio murió
# entre actuar y registrar, o el registro se perdió): los drop-ins de confinamiento (`90-arx-confine.conf`), el
# `NFTSet=` de un set de Arx (systemd ≥ 254) y las reglas de ufw que llevan el comentario «arx». Al arrancar se
# quitan los que ningún bloqueo ni intención pendiente nombra, y se dice (alto): dejar un servicio sin red o un origen
# bloqueado para siempre sin que nadie lo decidiera es peor que soltarlo; si el ataque sigue, se vuelve a ver.


def _orphan_refs() -> tuple[set, set, set]:
    """(unidades confinadas, reglas de ufw, comentarios de exfil) que nombra algún bloqueo o intención: lo que NO es
    huérfano. Se relee justo antes de cada borrado (revisión N8: un bloqueo nuevo pudo llegar entre medias)."""
    blocks = [b for b in blocking._load_blocks() if isinstance(b, dict)] + intents._load_intents()
    units, ufw_refs, tags = set(), set(), set()
    for b in blocks:
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") == "confine":
            units |= {str(u.get("unit")) for u in rv.get("units") or [] if isinstance(u, dict)}
            units |= {f"{t.get('template')}@.service" for t in rv.get("templates") or [] if isinstance(t, dict)}
        elif rv.get("tool") == "ufw_ip":
            ufw_refs.add(("ip", str(rv.get("ip"))))
        elif rv.get("tool") == "ufw":
            ufw_refs.add(("port", f"{rv.get('port')}/{rv.get('proto')}"))
        elif rv.get("tool") == "ufw_limit":   # el freno de SSH con ufw: una regla por puerto
            try:
                ip = str(nft._strict_ip(rv.get("ip")))
            except ValueError:
                ip = str(rv.get("ip"))
            ufw_refs |= {("limit", f"{ip}|{p}") for p in actuators._UfwLimit.ports(rv)}
        elif rv.get("tool") == "nft_exfil":
            tags.add(str(rv.get("tag")))
    return units, ufw_refs, tags


def _still_orphan(kind: str, key) -> bool:
    with config.locked():
        units, ufw_refs, tags = _orphan_refs()
    return {"unit": key not in units, "ufw": key not in ufw_refs, "exfil": key not in tags}[kind]


def sweep_orphans() -> list[dict]:
    if not _base._is_linux_root():
        return []
    out = []
    reload = False
    # drop-ins de confinamiento: el de ExecStartPre y el de NFTSet= (revisión N2)
    for name in (confinement._CONFINE_DROPIN, confinement._NFTSET_DROPIN):
        for path in sorted(glob.glob(os.path.join(confinement._SYSTEMD_DIR, "*.d", name))):
            unit = os.path.basename(os.path.dirname(path))[:-2]
            if not actuators._UNIT_NAME_RE.match(unit) or not _still_orphan("unit", unit):
                continue
            with contextlib.suppress(OSError):
                with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
                    text = fh.read(65536)
                m = re.search(r"add element inet arx (confined\d) '\{ \"([^\"]+)\" \}'", text)
                if m:
                    confinement._nft_cgroup("delete", m.group(1), m.group(2).replace("\\\\", "\\").replace("%%", "%"))
            if confinement._remove_own_dropin(path):
                reload = True
                out.append({"what": "dropin", "unit": unit})
    # NFTSet= de una versión anterior (set-property): sin las líneas de Arx, el resto del administrador intacto
    for path in sorted(glob.glob(os.path.join(confinement._SYSTEMD_CONTROL_DIR, "*.d", "50-NFTSet.conf"))):
        unit = os.path.basename(os.path.dirname(path))[:-2]
        if actuators._UNIT_NAME_RE.match(unit) and _still_orphan("unit", unit) and confinement._strip_arx_nftset(unit):
            reload = True
            out.append({"what": "nftset", "unit": unit})
    if reload:
        runcmd.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    out += _sweep_ufw()
    out += _sweep_exfil()
    out += actors.sweep_frozen_accounts()
    out += freezer.sweep_moving()
    for o in out:
        _base.record({"kind": "orphan_released", "sev": "high", "detail": tr(
            "something Arx had left in the system without a record was removed ({what}: {who}); if it was needed, "
            "Arx will see the attack again", what=o["what"], who=o.get("unit") or o.get("rule") or "?")})
    return out


_UFW_ARX = re.compile(r"^\[\s*(\d+)\]\s+(\S+)(?:\s+\(v6\))?\s+DENY(?:\s+IN)?\s+(\S+)(?:\s+\(v6\))?\s+#\s*arx\s*$")
_UFW_ARX_LIMIT = re.compile(r"^\[\s*(\d+)\]\s+(\d{1,5})/tcp(?:\s+\(v6\))?\s+LIMIT(?:\s+IN)?\s+(\S+)(?:\s+\(v6\))?\s+#\s*arx\s*$")
_UFW_GONE = re.compile(r"non-existent|Could not delete", re.I)


def _sweep_ufw() -> list[dict]:
    """Las reglas de ufw con el comentario «arx» que ningún bloqueo nombra. Revisión N8: se borran por su
    especificación CON el comentario (nunca por número, que se corre, ni sin comentario, que podría ser la del
    administrador), releyendo los registros justo antes."""
    if not runcmd.tool("ufw"):
        return []
    try:
        listing = runcmd.run(["ufw", "status", "numbered"], capture_output=True, text=True, timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return []
    specs = []
    for line in textlines(listing):
        if (lm := _UFW_ARX_LIMIT.match(line.strip())):   # el freno de SSH (ufw_limit) sin registro que lo nombre
            try:
                ip = str(nft._strict_ip(lm.group(3)))
            except ValueError:
                continue
            spec = (("limit", f"{ip}|{lm.group(2)}"),
                    ["limit", "proto", "tcp", "from", ip, "to", "any", "port", lm.group(2)])
            if spec not in specs:
                specs.append(spec)
            continue
        m = _UFW_ARX.match(line.strip())
        if not m:
            continue
        to, frm = m.group(2), m.group(3)
        if to == "Anywhere":
            try:
                ref, argv = ("ip", str(nft._strict_ip(frm))), ["deny", "from", str(nft._strict_ip(frm))]
            except ValueError:
                continue
        elif re.fullmatch(r"\d{1,5}/(?:tcp|udp)", to) and frm == "Anywhere":
            ref, argv = ("port", to), ["deny", to]
        else:
            continue
        if (ref, argv) not in specs:
            specs.append((ref, argv))
    out = []
    for ref, argv in specs:
        if not _still_orphan("ufw", ref):
            continue
        try:
            r = runcmd.run(["ufw", "delete", *argv, "comment", actuators.UFW_COMMENT], capture_output=True, text=True,
                               timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and not _UFW_GONE.search((r.stdout or "") + (r.stderr or "")):
            out.append({"what": "ufw", "rule": " ".join(argv)})
    return out


def _sweep_exfil() -> list[dict]:
    """Revisión N6: las reglas de límite de exfiltración de Arx (comentario arx-exfil-…) que ningún bloqueo nombra."""
    from arx.modules import exfil
    rules = exfil.limit_rules() or {}
    out = []
    for tag, handle in sorted(rules.items()):
        if not _still_orphan("exfil", tag):
            continue
        h = exfil.find_handle(tag)   # el handle de ahora (la cadena pudo cambiar)
        if not isinstance(h, int) or isinstance(h, bool):
            continue
        r = runcmd.run(["nft", "delete", "rule", "inet", "arx", exfil.CHAIN, "handle", str(h)],
                           capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            out.append({"what": "exfil", "rule": tag})
    return out


def orphan_account_locks() -> list[dict]:
    """Verificación final N3: al arrancar, las cuentas cerradas como las cierra Arx (`usermod -L -e 1`: un hash con «!»
    delante y caducidad 1) sin un bloqueo suyo registrado. Pasa si Arx la cerró con el disco lleno y el servidor se
    reinició antes de que el registro, que esperaba en /run, llegara al disco. No se reconstruye (pudo cerrarla otro con
    el mismo comando): se avisa con cómo abrirla."""
    try:
        with open(SHADOW_PATH, encoding="utf-8", errors="replace", newline="\n") as f:
            rows = [line.rstrip("\n").split(":") for line in f]
    except OSError:
        return []
    mine = {b["revert"].get("user") for b in blocking._load_blocks() if blocking._is_account_lock(b)}
    out = []
    for fields in rows:
        if len(fields) < 8 or fields[0] in mine or fields[0] == "root":
            continue
        pw, expire = fields[1], fields[7]
        if not (pw.startswith("!$") and len(pw) > 4 and expire == "1"):
            continue
        user = fields[0]
        out.append({"sev": "high", "kind": "account_lock_orphan", "item": user, "target": {"user": user},
                    "fp_key": f"account_lock_orphan|{user}",
                    "detail": tr("the account '{user}' is locked the way Arx locks accounts but Arx has no record of "
                                 "it (locked with the disk full and restarted before the record reached the disk?). "
                                 "If you want it open:  sudo usermod -U {user} && sudo chage -E -1 {user}", user=user),
                    "why": tr("a lock without its record cannot be undone with arx unlock; it can also be someone "
                              "else's lock")})
    return out


def _shadow_state(user: str) -> tuple[bool, str] | None:
    """(contraseña ya bloqueada, caducidad en días) de /etc/shadow. None si no se puede leer."""
    fields = _shadow_entry(user)
    return None if fields is None else (fields[1].startswith("!"), fields[7])


_ADMIN_SOURCES = ("/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d")
_ADMIN_MAX_AGE_S = 600
_admin_cache = memo.Memo(ttl=_ADMIN_MAX_AGE_S, retry=2.0, retry_max=60.0, size=8)   # por la firma de las fuentes


def _admin_signature() -> tuple:
    out = []
    for p in _ADMIN_SOURCES:
        try:
            out.append((p, statsig.settling(os.stat(p))))
            if os.path.isdir(p):
                for e in sorted(os.scandir(p), key=lambda e: e.name):
                    out.append((e.name, statsig.settling(e.stat(follow_symlinks=False))))
        except OSError:
            out.append((p, None))
    return tuple(out)


def _admin_census() -> tuple[frozenset, frozenset] | None:
    """(las que administran, las que no se pudo saber), recordado mientras passwd, group y sudoers no cambien (10 min
    como mucho) y solo si se supo de todas: en el señuelo (rc9) eran ~5 `sudo -l -U` por minuto, uno por cuenta y por
    cada señal de una intrusión. Un sudo que no contesta no deja a nadie como «no administra»: se vuelve a preguntar al
    poco. None: no se pudo saber nada."""
    def ask():
        got = _admin_accounts_now()
        unsure = frozenset(getattr(got, "unsure", ()) or ())
        res = (frozenset(got), unsure)
        return memo.Partial(res) if unsure else res
    return _admin_cache.get(_admin_signature(), ask, None)


def _admin_accounts() -> set[str]:
    """Las cuentas con administración: uid 0, grupos de admin y lo que conceda sudoers. Las que no se pudo saber
    cuentan como si administraran (se exige más). Sin saber nada, lanza (como quien pregunta a sudo y no contesta)."""
    census = _admin_census()
    if census is None:
        raise OSError("the accounts with administration could not be read")
    out = admins.Census(census[0] | census[1])
    out.unsure = census[1]
    return out


def _admin_accounts_now() -> set[str]:
    """Las cuentas locales que administran: lo decide `admins` (revisión O2, una sola implementación: grupos con
    NSS, pam_wheel, doas y sudo sin filtro de uid)."""
    return admins.admin_names()


_LOCKOUT_HINT: dict = {}   # cuenta → {"since", "fresh"}: lo que pide quien va a quitarle el acceso (_lock_account)
_LOCKOUT: dict = {}        # cuenta → las demás cuentas comprobadas la última vez (para el aviso)
_REFUSED_LAST: dict = {}   # cuenta → cuándo se dejó sin bloquear por ser la última que puede entrar


def _leaves_no_admin(user: str) -> bool:
    """¿Quitarle el acceso a esta cuenta dejaría el servidor sin nadie que pueda entrar y administrarlo?

    Una defensa que te deja fuera de tu propio servidor es peor que ninguna. Lo decide doors (rc4, puertas: lo que
    sshd, PAM, shadow y sudo hacen de verdad con cada cuenta): solo cuenta lo que es una puerta seguro y que ya estaba
    en la base aceptada antes del incidente; lo dudoso no cuenta. Sin poder comprobarlo, se asume que no queda.
    """
    hint = _LOCKOUT_HINT.pop(user, None) or {}
    try:
        names = _admin_accounts()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._leaves_no_admin", _err)
        return True
    if user not in names:
        return False
    # de respaldo solo cuenta una cuenta que se SABE que administra: una dudosa nunca deja bloquear a la última segura
    known = set(names) - set(getattr(names, "unsure", ()) or ())
    from arx.modules import doors
    since = hint.get("since") or time.time()
    try:
        others = doors.admins_with_door(exclude={user}, since=since, fresh=bool(hint.get("fresh")), names=known,
                                        **doors.context(since))
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._leaves_no_admin", _err)
        return True
    _LOCKOUT[user] = others
    return not any(o["state"] == doors.YES for o in others)


def _since_of(finding: dict | None) -> float:
    """El comienzo del incidente de un hallazgo (la primera vez que se vio), o ahora."""
    for k in ("since", "first_seen", "at"):
        v = (finding or {}).get(k)
        if isinstance(v, (int, float)) and v > 0:
            return float(v)
        if isinstance(v, str) and v:
            try:
                dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
            except ValueError:
                continue
            return dt.timestamp()
    return time.time()


def refused_last_admin(user: str, within_s: float = 300.0) -> bool:
    """¿Se acaba de dejar sin bloquear por ser la última cuenta que puede entrar?"""
    t = _REFUSED_LAST.get(user)
    return t is not None and 0 <= time.time() - t < within_s


def lockout_text(user: str) -> str:
    """Por qué no se bloqueó: sería la última que puede entrar; quién queda como puerta y por qué las demás no cuentan."""
    from arx.modules import doors
    others = _LOCKOUT.get(user) or []
    lines = [tr("'{user}' would be the last one who can get in and administer: locking it would leave you out of the "
                "server. Not locked", user=user)]
    lines += ["  · " + ln for ln in doors.explain(others)]
    if not any(o["state"] == doors.YES for o in others):
        lines.append("  " + tr("Nobody else can get in: only through your provider's console"))
    lines.append("  (" + tr(doors.FIREWALL_NOTE) + ")")
    return "\n".join(lines)


def _session_only_reason(user: str) -> str | None:
    """Por qué la cuenta NO se puede bloquear pero SÍ se puede responder a un acceso nuevo suyo: «system» (root y las
    cuentas de sistema, que no se bloquean nunca) o «last_admin» (bloquearla te dejaría fuera del servidor).

    Para esas cuentas el Tier 2 no ofrece bloquearlas (no se ejecutaría): ofrece bloquear el origen del acceso y cerrar
    esa sesión. None para cualquier otra, o si no se puede saber (se queda con el plan de siempre)."""
    import pwd

    if not _base._USERNAME_RE.fullmatch(user):
        return None
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return None
    if user == "root" or uid < 1000:
        return "system"
    if _base._is_linux_root() and _leaves_no_admin(user):
        return "last_admin"
    return None


def _session_plan(reason: str) -> dict:
    why = (tr("it is the last administration account with access: locking it would lock you out of the server. An "
              "unknown access to it is answered by blocking where it comes from (the block expires on its own) and "
              "closing that session. It needs your word") if reason == "last_admin" else
           tr("root and system accounts are never locked: an unknown access to one is answered by blocking where it "
              "comes from (the block expires on its own) and closing that session. It needs your word"))
    return {"tier": 2, "reversible": False, "why": why,
            "action": tr("block the origin IP and close that session (the account itself is not locked)")}


def _lock_account(user: str, finding: dict, allow_uid0: bool = False, accept_lockout: bool = False,
                  allow_last_admin: bool = False) -> tuple[bool, str]:
    """Bloquea los accesos NUEVOS de una cuenta y devuelve (bloqueada, explicación).

    `usermod -L` solo bloquea la contraseña: una llave SSH sigue entrando (comprobado con
    UsePAM yes). Por eso se caduca también la cuenta (-e 1). Se guarda el estado previo para
    restaurarlo tal cual, y el bloqueo no caduca: decide una persona con `arx unlock`.

    Jamás root, ni cuentas de sistema sin shell de entrada, ni cuentas fuera-de-límites, ni la última
    con administración: bloquear una de esas dejaría el host sin acceso. De una cuenta de sistema con shell
    (uid < 1000) se cierra la contraseña (y la cuenta solo si tiene llaves): su servicio y su cron siguen. `allow_uid0` es para
    un alias de root que un humano ha decidido bloquear: `usermod` lo hace por nombre.
    """
    import pwd

    if not _base._USERNAME_RE.fullmatch(user):
        return False, tr("invalid account name ({user}): not locked", user=user)
    try:
        uid = pwd.getpwnam(user).pw_uid
    except KeyError:
        return False, tr("account '{user}' no longer exists: nothing to lock", user=user)
    # Una cuenta de sistema sin shell de entrada no se bloquea (nadie entra con ella y bloquearla tumbaría su servicio).
    # Con shell y contraseña SÍ es una puerta (servidor de pruebas: `backup`, uid 34, /bin/bash, contraseña adivinada
    # desde dentro): se cierra su contraseña y, si tiene llaves, también la cuenta; sus servicios y su cron siguen.
    system = 0 < uid < 1000
    if user == "root" or (uid == 0 and not allow_uid0) or (system and not _login_shell(user)):
        return False, tr("system account ({user}, uid {uid}): never locked automatically",
                         user=user, uid=uid)
    if user in policy._out_of_bounds(config.load_config()):
        return False, tr("account '{user}' marked out-of-bounds: not locked", user=user)
    if not runcmd.tool("usermod"):
        return False, tr("no usermod on this host: no safe account-lock executor")
    state = _shadow_state(user)
    prior = next((b for b in blocking._load_blocks() if blocking._is_account_lock(b) and b["revert"].get("user") == user), None)
    if prior and (state is None or _still_locked(state, prior)):
        # bloquear otra vez guardaría "bloqueada" como estado previo y nunca se restauraría
        return True, tr("account '{user}' was already locked by Arx. Your call:  arx unlock {user}",
                        user=user)
    if state is None:
        return False, tr("could not read the state of '{user}' in /etc/shadow: not locked",
                         user=user)
    if accept_lockout:   # una persona lo aceptó con su cuenta (arx authorize … --accept-lockout)
        _base.record({"kind": "lockout_accepted", "sev": "high", "detail": tr("'{user}' is locked although it could be "
                                                                         "the last one who can get in: a person "
                                                                         "accepted it", user=user)})
    elif not allow_last_admin:   # 0.1.3 (F3): a person who was told and named it, yes
        _LOCKOUT_HINT[user] = {"since": _since_of(finding), "fresh": True}   # sin caché antes de quitar un acceso
        if _leaves_no_admin(user):
            _REFUSED_LAST[user] = time.time()
            return False, lockout_text(user)
    was_locked, expire = state
    if prior:   # Arx la bloqueó y alguien la abrió por fuera de `arx unlock` (o es otra cuenta con el mismo nombre):
        # se vuelve a cerrar y se conserva el estado de ANTES del primer bloqueo, que es lo que `unlock` restaura
        was_locked, expire = bool(prior["revert"].get("was_locked")), str(prior["revert"].get("expire") or "")
    keys = system and _has_keys(user)
    base_revert = {"tool": "usermod", "user": user, "uid": uid, "was_locked": was_locked, "expire": expire,
                   **({"system": True} if system else {}), **({"samba": True} if prior and prior["revert"].get("samba")
                                                              else {})}
    intent = policy._intend_block(finding, base_revert)   # R-N6: en disco antes de cerrarla, o no se cierra
    if intent is None:
        return False, tr("could not write the record of the account lock to disk (disk full?): '{user}' was NOT "
                         "locked, so it can never stay locked without Arx knowing how to open it", user=user)
    argv = ["usermod", "-L", *(["-e", "1"] if not system or keys else []), user]
    actuators.note_own_write(runcmd.tool("usermod") or "usermod")
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
    except subprocess.TimeoutExpired:
        raise   # 03-H8: pudo cerrarla: la intención se queda y reconcile_intents mira /etc/shadow
    except (OSError, subprocess.SubprocessError):
        intents._drop_intent(intent)
        raise
    if r.returncode != 0:   # el registro previo sigue: `arx unlock` sabrá restaurar el estado de antes
        intents._drop_intent(intent)
        return False, tr("could not lock the account ({v})", v=r.stderr.strip()[:48])
    if prior:
        _base.record({"kind": "lock_reapplied", "sev": "high", "detail": tr("account '{user}' was locked by Arx and is "
                                                                       "open again: locked again", user=user)})
        with config.locked():   # 03-H7
            blocking._save_blocks([b for b in blocking._load_blocks() if not (blocking._is_account_lock(b) and b["revert"].get("user") == user
                                                            and b.get("intent") != intent)])
    # Samba autentica con su propia base: sin esto, un PC infectado vuelve a entrar. Al volver a cerrarla, lo que Arx
    # ya deshabilitó la primera vez sigue siendo suyo (unlock lo devuelve)
    samba = _samba_disable(user) or bool(prior and prior["revert"].get("samba"))
    blocking.register_block(finding, {"tool": "usermod", "user": user, "uid": uid,
                             "was_locked": was_locked, "expire": expire,
                             **({"system": True} if system else {}), **({"samba": True} if samba else {})},
                   ttl_min=None, replaces=intent)
    if system and not keys:
        return True, (tr("system account '{user}' (uid {uid}) was used to log in: its password is locked, its "
                         "services and scheduled jobs keep running. It does not unlock on its own: your call with  "
                         "arx unlock {user}", user=user, uid=uid))
    return True, (tr("account '{user}' locked: no entry by password or SSH key. It does not unlock "
                     "on its own: your call with  arx unlock {user}", user=user)
                  + (tr(" · its Samba access is disabled too") if samba else ""))


# Samba guarda sus propias contraseñas (passdb): bloquear la de Unix no le quita el acceso a una cuenta por SMB
# (señuelo, rc9: `compras` contenida tras un ransomware por Samba seguía con «Account Flags: [U]»).
_SMB_FLAGS = re.compile(r"^Account Flags:\s*\[([A-Z ]*)\]", re.M)


def _samba_flags(user: str) -> str | None:
    """Las banderas de la cuenta en la base de Samba, o None si Samba no la tiene (o no hay Samba)."""
    if not runcmd.tool("pdbedit"):
        return None
    try:
        r = runcmd.run(["pdbedit", "-L", "-v", "-u", user], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = _SMB_FLAGS.search(r.stdout or "") if r.returncode == 0 else None
    return m.group(1) if m else None


def _samba_disable(user: str) -> bool:
    """Deshabilita la cuenta en Samba si la tiene y estaba habilitada. True si Arx la deshabilitó (para devolverla)."""
    flags = _samba_flags(user)
    if flags is None or "D" in flags or not runcmd.tool("smbpasswd"):
        return False
    try:
        r = runcmd.run(["smbpasswd", "-d", user], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def _samba_enable(user: str) -> bool:
    if not runcmd.tool("smbpasswd"):
        return False
    try:
        return runcmd.run(["smbpasswd", "-e", user], capture_output=True, text=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _still_locked(state: tuple, block: dict) -> bool:
    """¿Sigue como Arx la dejó? Caducada (-e 1) o, si solo se cerró la contraseña (cuenta de sistema), con «!»."""
    was_locked, expire = state
    if block["revert"].get("system") and not str(expire) == "1":
        return bool(was_locked)
    return str(expire) == "1"


def _login_shell(user: str) -> bool:
    import pwd
    try:
        shell = getattr(pwd.getpwnam(user), "pw_shell", "") or ""
    except KeyError:
        return False
    return bool(shell) and not shell.endswith(("nologin", "false", "/sync", "/shutdown", "/halt"))


def _has_keys(user: str) -> bool:
    import pwd
    try:
        return os.path.getsize(os.path.join(getattr(pwd.getpwnam(user), "pw_dir", "") or "/nonexistent", ".ssh",
                                            "authorized_keys")) > 0
    except (KeyError, OSError):
        return False


def _proc_uid(pid: int) -> int | None:
    try:
        return os.stat(f"/proc/{pid}").st_uid
    except OSError:
        return None


def _is_zombie(pid: int) -> bool:
    """Un zombi ya murió: solo espera a que su padre lo recoja, y contarlo como vivo sería falso."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rpartition(b")")[2].split()[0] == b"Z"
    except (OSError, IndexError):
        return True  # ya no está


def _of_account(pid: int, uid: int) -> bool:
    """¿Corre con esa cuenta, o nació de su sesión (loginuid)?"""
    if _proc_uid(pid) == uid:
        return True
    try:
        with open(f"/proc/{pid}/loginuid", encoding="ascii", newline="\n") as f:
            return int(f.read().strip() or -1) == uid
    except (OSError, ValueError):
        return False


def _account_processes(uid: int) -> list[dict]:
    """Procesos de la cuenta: los suyos y los nacidos de su sesión (loginuid), como un `sudo -i`."""
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        birth = procsig.birth_of(pid)  # lo primero: el nacimiento del proceso que se enumera, para señalar a ESE
        if not _of_account(pid, uid) or _is_zombie(pid):
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as f:
                cmd = f.read(200).replace(b"\0", b" ").decode("utf-8", "backslashreplace").strip()
        except OSError:
            continue  # murió entre listado y lectura
        out.append({"pid": pid, "cmd": printable(cmd), "birth": birth})
    return out


def _stop_and_kill(targets: dict) -> None:
    """SIGSTOP a todos y luego SIGKILL a todos, por pidfd: lo que muera y vea su número reutilizado entre una y otra no
    recibe nada. `targets` es {pid: nacimiento o None}; None sin nacimiento (sin identidad que comprobar) solo si el
    llamador no lo conoce, no si el proceso ya no estaba."""
    handles = []
    try:
        for pid, birth in targets.items():
            h = procsig.acquire(pid, birth=birth)
            if h is not None:
                _base._note_fallback(h)
                handles.append(h)
        for sig in (signal.SIGSTOP, signal.SIGKILL):
            for h in handles:
                h.send(sig)
    finally:
        for h in handles:
            h.close()


def _close_sessions(uid: int) -> tuple[list[dict], list[int]]:
    """Cierra todo lo que corre bajo la cuenta. Devuelve (procesos cerrados, supervivientes).

    Donde el cgroup es entero de la cuenta (su porción, un servicio suyo), `cgroup.kill`: también lo que esté naciendo.
    Lo demás, SIGSTOP y SIGKILL por descriptor. Se repasa hasta que dos vueltas seguidas no encuentren a nadie, con
    plazo; si solo quedan los ya señalados (uno que no puede morir aún), se deja y se dice. Nunca con uid < 1000:
    compartirlo con root o con un servicio mataría lo que no toca.
    """
    if uid < 1000:
        return [], []
    spared = {1, os.getpid(), os.getppid()}
    closed: dict[int, dict] = {}
    signalled: set = set()
    quiet, stuck, alive = 0, 0, []
    deadline = time.monotonic() + ending.BUDGET_S
    while True:
        procs = [p for p in _account_processes(uid) if p["pid"] not in spared]
        alive = [p["pid"] for p in procs]
        if not procs:
            quiet += 1
            if quiet >= ending.QUIET:
                break
            time.sleep(ending.PAUSE_S)
            continue
        quiet = 0
        now = {(p["pid"], p.get("birth")) for p in procs}
        stuck = stuck + 1 if now <= signalled else 0
        if stuck >= ending.STUCK or time.monotonic() > deadline:
            break
        signalled |= now
        ending.kill_own([actors._slice_path(uid), *(confinement._cgroup_of(p) for p in alive)],
                        lambda pid: pid not in spared and _of_account(pid, uid))
        _stop_and_kill({p["pid"]: p.get("birth") for p in procs if "birth" not in p or p["birth"] is not None})
        closed.update({p["pid"]: p for p in procs})
        time.sleep(0.2)
    return [p for pid, p in closed.items() if pid not in alive], alive


def _block_origin(origin: str, user: str, cfg: dict | None, locked: bool = True,
                  indefinite: bool = False) -> str | None:
    """También se cierra la IP de origen: con una credencial robada, el atacante probaría otra
    cuenta. Respeta a quien nunca se bloquea. Con `indefinite` (una intrusión CONFIRMADA) no caduca: espera a que una
    persona lo mantenga, lo haga permanente o lo levante (una IP cambia de manos, por eso decide alguien y no el reloj).
    `locked` False: la cuenta no se bloqueó (root, última de administración), solo se cerró esa sesión."""
    origin = selfnet.canon(origin)
    if origin is None:
        return None
    f = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": origin}, "origin_of": user,
         "fp_key": f"auth_bruteforce|origen de la cuenta bloqueada {user}: {origin}",
         "detail": tr("origin of locked account {user}: {origin}", user=user, origin=origin)}
    if not locked:
        f["fp_key"] = f"auth_bruteforce|origen de la sesión cerrada de {user}: {origin}"
        f["detail"] = tr("origin of the session closed for {user}: {origin}", user=user, origin=origin)
    reason = policy.protected_reason(f, cfg)
    if reason:
        return tr("its IP {origin} is not blocked: {reason}", origin=origin, reason=reason)
    if indefinite:
        f["group"] = f"intrusion:{user}"
    status, revert = tier1._execute_tier1(f, cfg, ttl_min=None if indefinite else _base.DEFAULT_TTL_MIN)
    if revert and not revert.get("existing"):   # 07-#7: lo que ya estaba bloqueado no gasta freno
        blocking._note_action(finding=f)
    return status


# 05-B R2b: por su entrada del registro
LLM_LOCKS_FILE = statefile.lookup("llm_locks.json")
CLEARED_FILE = statefile.lookup("human_cleared.json")


def _llm_locks_path():
    return LLM_LOCKS_FILE.path()


def _recent_llm_locks(now: datetime) -> list[str]:
    cutoff = now - timedelta(hours=1)
    return [t for t in LLM_LOCKS_FILE.read([]) if (_base._parse_dt(t) or cutoff) > cutoff]


# `accept()` de un acceso borra el hallazgo; que una persona lo aceptó queda aquí (como `human_cleared` de `unlock`) para que,
# si el mismo hallazgo vuelve a aparecer, nazca ya decidido y el modelo no lo pueda contradecir. Acotado en tiempo y en número.
CLEARED_DAYS = 30
CLEARED_MAX = 500


def _cleared_path():
    return CLEARED_FILE.path()


def _read_cleared() -> dict:
    data = CLEARED_FILE.read({})
    return data if isinstance(data, dict) else {}


def _mark_cleared(fp: str, now=None) -> None:
    now = now or _base._now()
    horizon = now - timedelta(days=CLEARED_DAYS)
    with config.locked():
        marks = {k: v for k, v in _read_cleared().items()
                 if isinstance(k, str) and (_base._parse_dt(v) or horizon) > horizon}
        marks[fp] = _base._iso(now)
        if len(marks) > CLEARED_MAX:
            marks = dict(sorted(marks.items(), key=lambda kv: kv[1])[-CLEARED_MAX:])
        CLEARED_FILE.write(marks)


def _was_cleared(fp: str) -> bool:
    return fp in _read_cleared()


def _verdict_refusal(user: str, origin: str, entry: dict | None, enforce: bool,
                     cfg: dict, now: datetime) -> str | None:
    """Por qué NO se actúa sobre un veredicto del modelo. Todo esto lo decide el código."""
    if not enforce:
        return tr("observe mode: with --enforce its access would have been closed")
    if cfg.get("llm_identity_actions") is False:
        return tr("disabled in the configuration (llm_identity_actions)")
    if entry is None:  # aceptado u olvidado mientras el modelo pensaba (hasta 180 s): una persona ya decidió
        return tr("it is no longer open (you accepted or forgot it): the model does not overrule you")
    if entry.get("human_cleared"):
        return tr("you already unlocked it: the model does not overrule you")
    if not identity.has_live_session(user, origin):
        return tr("no verifiable live session from that origin (auth.log can be forged)")
    if len(_recent_llm_locks(now)) >= _base.MAX_LLM_LOCKS_PER_HOUR:
        return tr("it already locked {MAX_LLM_LOCKS_PER_HOUR} accounts in an hour: it may be "
                  "manipulated", MAX_LLM_LOCKS_PER_HOUR=_base.MAX_LLM_LOCKS_PER_HOUR)
    return None


def apply_verdicts(pairs: list[tuple[dict, dict]], verdicts: list[dict], enforce: bool = False,
                   cfg: dict | None = None, now=None) -> list[dict]:
    """Aplica los veredictos del modelo sobre cuentas señaladas. Devuelve un informe por cada una.

    El modelo lee datos que un atacante puede escribir, así que nunca elige a quién: solo cuenta
    su veredicto sobre un hallazgo `login_users` de este lote, que ya señaló la capa determinista.
    Sin modelo, o por debajo del umbral, sigue siendo Tier 2 y decide el humano.
    """
    cfg = cfg if cfg is not None else {}
    now = now or _base._now()
    threshold = int(cfg.get("llm_lock_min_confidence", _base.LLM_LOCK_MIN_CONFIDENCE))
    by_fp = {o.get("fp"): f for f, o in pairs}
    reports = []
    with config.locked():
        for v in verdicts:
            finding = by_fp.get(v["id"])
            if not finding or finding.get("kind") != "login_users":
                continue
            if v["verdict"] not in ("threat", "suspicion") or v["confidence"] < threshold:
                continue
            st = findings_store.load_findings()
            item = str((finding.get("target") or {}).get("user") or "")
            user, _, origin = item.partition("@")
            refusal = _verdict_refusal(user, origin, st.get(v["id"]), enforce, cfg, now)
            decided = tr("the model, without waiting for your word (--enforce allows it)")
            if refusal:
                rep = {"user": user, "origin": origin, "locked": False, "decided_by": decided,
                       "verdict": v, "detail": finding.get("detail"), "lock": refusal,
                       "closed": [], "survivors": [], "origin_block": None}
                rep["summary"] = identity._identity_summary(rep) + tr("\n  Still waiting on you:  arx "
                                                             "authorize {v}", v=tier2.pending_id_of(v['id']))
                _base.record({"kind": "identity_refused", "sev": finding.get("sev"), "detail": finding.get("detail"),
                        "result": rep["summary"], "verdict": v})
                reports.append(rep)
                continue
            rep = identity.contain_identity(finding, decided, v, cfg)
            if not rep["locked"] and _session_only_reason(user):
                # el modelo nunca actúa sobre root ni la última cuenta de administración, ni con --enforce: eso
                # solo lo hace una persona con su palabra (`arx authorize`), y se le dice cómo
                rep["summary"] += tr("\n  To block its origin and close that session:  arx authorize {v}",
                                     v=tier2.pending_id_of(v["id"]))
            if rep["locked"]:
                LLM_LOCKS_FILE.write(_recent_llm_locks(now) + [_base._iso(now)])
                tier2._save_pending([p for p in tier2._load_pending() if not tier2.pending_is(p, v["id"])])
                if v["id"] in st:
                    st[v["id"]]["status"] = tr("locked by model verdict → your call: arx unlock "
                                               "{user}", user=user)
                    findings_store._save_findings(st)
            reports.append(rep)
    return reports


def locked_accounts() -> list[dict]:
    """Cuentas que Arx mantiene bloqueadas. `kept_by`: alguien (la IA o una persona) decidió mantenerla bloqueada; ya no
    es un recordatorio, pero solo una persona la desbloquea."""
    return [{"user": b["revert"].get("user"), "since": b.get("applied_at"), "detail": b.get("detail"),
             **({"kept_by": b["kept_by"], "kept_at": b.get("kept_at")} if b.get("kept_by") else {})}
            for b in blocking._load_blocks() if blocking._is_account_lock(b)]


def keep_account_locked(user: str, by: str, now=None) -> tuple[bool, str]:
    """rc13: «mantener la cuenta bloqueada». No cambia nada en el sistema: la cuenta sigue cerrada y deja de esperar
    una decisión (sin recordatorios). Endurece: no pide palabra."""
    now = now or _base._now()
    with config.locked():
        blocks = blocking._load_blocks()
        mine = [b for b in blocks if blocking._is_account_lock(b) and b["revert"].get("user") == user]
        if not mine:
            return False, tr("Arx has not locked account {user}.", user=user)
        for b in mine:
            b.update(kept_by=str(by)[:40], kept_at=_base._iso(now))
        blocking._save_blocks(blocks)
    _base.record({"kind": "account_kept_locked", "sev": "info", "user": user, "by": str(by)[:40],
            "detail": tr("account {user} stays locked by decision of {by}", user=user, by=str(by)[:40])})
    return True, tr("account {user} stays locked; it is no longer waiting for a decision", user=user)


def unkeep_account(user: str) -> tuple[bool, str]:
    """Deshace «mantener bloqueada»: la cuenta sigue bloqueada y vuelve a esperar una decisión."""
    with config.locked():
        blocks = blocking._load_blocks()
        mine = [b for b in blocks if blocking._is_account_lock(b) and b["revert"].get("user") == user]
        if not mine:
            return False, tr("Arx has not locked account {user}.", user=user)
        for b in mine:
            b.pop("kept_by", None)
            b.pop("kept_at", None)
        blocking._save_blocks(blocks)
    return True, tr("account {user} is still locked and waiting for your decision again", user=user)


def unlock_account(user: str) -> str | None:
    """Levanta un bloqueo de cuenta (la palabra la verifica el llamador). None si no había.

    Es la decisión de una persona, y manda: el modelo no vuelve a bloquear esa cuenta por el
    mismo hallazgo, ni se vuelve a pedir autorización para ello.
    """
    with config.locked():
        blocks = blocking._load_blocks()
        mine = [b for b in blocks if blocking._is_account_lock(b) and b["revert"].get("user") == user]
        if not mine:
            return None
        done = actuators._apply_revert(mine[0]["revert"]) if _base._is_linux_root() else tr("ready to run on the target")
        if blocking.revert_failed(done):
            return done  # sigue bloqueada: no se finge
        # su IP de origen tampoco debe seguir cerrada una hora más; lo que alguien decidió mantener o hacer
        # permanente es otra decisión, sobre esa IP: se respeta (se levanta con arx blocks lift)
        origin = [b for b in blocks if b.get("origin_of") == user and b.get("decision") not in ("kept", "permanent")]
        for b in origin:
            if _base._is_linux_root():
                actuators._apply_revert(b.get("revert"))
        blocking._save_blocks([b for b in blocks if b not in mine and b not in origin])
        blocking._note_reverted(mine, "unlock")
        st = findings_store.load_findings()
        for e in st.values():
            if e.get("kind") == "login_users" and str(e.get("item", "")).partition("@")[0] == user:
                e["human_cleared"] = True
        findings_store._save_findings(st)
        tier2._save_pending([p for p in tier2._load_pending() if not (
            p.get("kind") == "login_users"
            and str((p.get("target") or {}).get("user", "")).partition("@")[0] == user)])
    if _base._is_linux_root():
        actors.thaw_account(user)   # si además estaba congelada entera, puede volver a entrar ya
    # B100 (señuelo, 11-dic): la prueba que tenía la cuenta queda juzgada; fuera del bloqueo del estado (ver intrusion)
    try:
        from arx.modules import intrusion
        intrusion.human_cleared(user)
    except Exception as _err:  # noqa: BLE001 - el desbloqueo ya está hecho; esto solo evita que vuelva por lo mismo
        vitals.swallowed("response.unlock_account", _err)
        pass
    _base.record({"kind": "identity_unlocked", "detail": tr("account '{user}' unlocked by human decision",
                                                      user=user),
            "result": done, **blocking.reverted_kinds(mine)})
    return done
