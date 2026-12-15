"""Arx · accounts — las cuentas de Arx: quién gobierna Arx en este servidor (rc14)

Diseño aprobado por Mauricio el 2026-12-12 (DevelopDocs/diseno-cuentas-rc14.md). En vez de una «palabra» compartida,
cada persona tiene su cuenta:
  · nombre (3-32: minúsculas, dígitos y . - _ empezando por letra) y un nombre visible;
  · su clave de seguridad (12-128 caracteres, frase si quiere; scrypt);
  · SU TOTP (Google o Microsoft Authenticator), obligatorio: cada código vale una vez, 5 fallos bloquean 15 min;
  · su semilla de recuperación: 12 palabras BIP-39 (con suma de comprobación), mostradas una vez;
  · su rol: un superadmin (el responsable de Arx en el servidor), admins y subadmins con grupos de permisos.

Reglas de gestión:
  · superadmin: todo; gestiona cualquier cuenta por debajo (aunque no la haya creado); transfiere el puesto.
  · admin: todos los permisos; crea y borra subadmins (de cualquiera); no toca admins ni al superadmin.
  · subadmin: solo sus permisos (read, operate, decide, maintain, configure); nunca gestiona cuentas.
Sucesión: transferencia con las dos partes (quien entrega y quien recibe, cada uno con su clave y su TOTP); y, si el
superadmin ya no está, dos admins lo piden y a las 72 h pasa salvo veto. La semilla recupera una cuenta solo con root
en el servidor (`arx account recover`): nunca por Telegram, la consola ni `arx remote`.

Límite honesto: estas cuentas gobiernan lo que se hace CON Arx. Root en el servidor puede leer sus ficheros; con la
autoprotección no puede pararlo sin una cuenta.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
import unicodedata

from arx import config, obstime, totp
from arx.i18n import lang, tr

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
RESERVED = frozenset({"root", "arx", "system", "admin", "superadmin", "daemon", "nobody", "arx-admin", "everyone"})
ROLES = ("superadmin", "admin", "subadmin")
PERMS = ("read", "operate", "decide", "maintain", "configure")
PW_MIN, PW_MAX = 12, 128
DISPLAY_MAX = 64
TOTP_FAILS_MAX = 5
LOCK_S = 15 * 60
SEED_WORDS = 12
TRANSFER_TTL_S = 24 * 3600
EMERGENCY_WAIT_S = 72 * 3600
EMERGENCY_ADMINS = 2
SCRYPT_N = 2 ** 15
# claves que nadie debería usar (corta: lo importante es la longitud mínima y no contener el nombre)
COMMON = frozenset({"password1234", "contraseña123", "123456789012", "qwertyuiop12", "administrator",
                    "adminadmin123", "changeme1234", "letmein12345", "iloveyou1234", "passw0rd1234",
                    "welcome12345", "bienvenido123", "abcdefghijkl", "aaaaaaaaaaaa", "111111111111"})


# ── almacenamiento ───────────────────────────────────────────────────────────
def _path():
    return config.config_dir() / "accounts.json"


def load() -> dict:
    d = config.read_json(_path(), {}) or {}
    d = d if isinstance(d, dict) else {}
    d.setdefault("accounts", {})
    return d


def _save(d: dict) -> None:
    config.write_json(_path(), d)


def exist() -> bool:
    """¿Se gobierna con cuentas? Sin ninguna todavía, la palabra de siempre sigue valiendo (migración). Desde el primer
    superadmin queda la marca `accounts_since` en la configuración: si accounts.json desaparece o se daña, esto sigue
    siendo verdad y no se autoriza nada (revisión rc14, pista D, B3: la palabra volvía a valer en silencio)."""
    return bool(load()["accounts"]) or bool((config.load_config() or {}).get("accounts_since"))


def lost() -> bool:
    """El servidor se gobernaba con cuentas y su fichero ya no las tiene."""
    return not load()["accounts"] and bool((config.load_config() or {}).get("accounts_since"))


def owner() -> str | None:
    d = load()
    return next((n for n, a in d["accounts"].items() if a.get("role") == "superadmin"), None)


def _secret_of(name: str) -> str:
    return ((config.load_secrets().get("accounts_totp") or {}).get(name)) or ""


def _set_secret(name: str, secret: str | None) -> None:
    sec = config.load_secrets()
    box = dict(sec.get("accounts_totp") or {})
    if secret is None:
        box.pop(name, None)
    else:
        box[name] = secret
    sec["accounts_totp"] = box
    config.save_secrets(sec)


def _now() -> float:
    return time.time()


def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


# ── validación ───────────────────────────────────────────────────────────────
def name_problem(name: str) -> str | None:
    if not NAME_RE.match(str(name or "")):
        return tr("an account name has 3 to 32 characters: lowercase letters, digits and . - _, starting with a letter")
    if name in RESERVED:
        return tr("{name} is reserved", name=name)
    return None


def password_problem(pw: str, name: str) -> str | None:
    pw = str(pw or "")
    if not PW_MIN <= len(pw) <= PW_MAX:
        return tr("the security key needs {lo} to {hi} characters (a phrase is fine)", lo=PW_MIN, hi=PW_MAX)
    low = pw.lower()
    if low in COMMON or len(set(low)) < 4:
        return tr("that key is too common or too repetitive")
    if name and name.lower() in low:
        return tr("the key cannot contain the account name")
    return None


def hash_pw(pw: str) -> dict:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=SCRYPT_N, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
    return {"algo": "scrypt", "n": SCRYPT_N, "r": 8, "p": 1, "salt": salt.hex(), "hash": h.hex()}


def verify_pw(pw: str, stored: dict | None) -> bool:
    if not isinstance(stored, dict) or stored.get("algo") != "scrypt":
        return False
    try:
        h = hashlib.scrypt(str(pw or "").encode(), salt=bytes.fromhex(stored["salt"]), n=int(stored["n"]),
                           r=int(stored["r"]), p=int(stored["p"]), dklen=32, maxmem=64 * 1024 * 1024)
    except (KeyError, ValueError, TypeError):
        return False
    return hmac.compare_digest(h.hex(), str(stored.get("hash")))


# ── semilla de recuperación (BIP-39) ─────────────────────────────────────────
def _plain(word: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", str(word).lower()) if not unicodedata.combining(c))


def _words(language: str | None = None) -> tuple[str, ...]:
    from arx import bip39_words
    return bip39_words.ES if (language or lang()) == "es" else bip39_words.EN


def new_seed(language: str | None = None, entropy: bytes | None = None) -> list[str]:
    """12 palabras: 128 bits de azar y 4 de suma de comprobación (BIP-39)."""
    ent = entropy if entropy is not None else secrets.token_bytes(16)
    bits = int.from_bytes(ent, "big") << 4 | hashlib.sha256(ent).digest()[0] >> 4
    words = _words(language)
    return [words[(bits >> (11 * (SEED_WORDS - 1 - i))) & 0x7FF] for i in range(SEED_WORDS)]


def seed_entropy(text: str) -> bytes | None:
    """Los 16 bytes de una semilla escrita (en español o en inglés, con o sin tildes), o None si una palabra no existe o
    la suma de comprobación no cuadra (una palabra mal copiada se nota)."""
    got = [_plain(w) for w in str(text or "").split()]
    if len(got) != SEED_WORDS:
        return None
    for language in ("es", "en"):
        index = {_plain(w): i for i, w in enumerate(_words(language))}
        if not all(w in index for w in got):
            continue
        bits = 0
        for w in got:
            bits = bits << 11 | index[w]
        ent = (bits >> 4).to_bytes(16, "big")
        if hashlib.sha256(ent).digest()[0] >> 4 == bits & 0xF:
            return ent
    return None


def _seed_hash(ent: bytes) -> dict:
    return hash_pw(ent.hex())


# ── TOTP por cuenta ──────────────────────────────────────────────────────────
def check_code(name: str, code: str, now: float | None = None) -> str | None:
    """None si el código de esa cuenta vale (y lo gasta); si no, por qué. 5 fallos: 15 min sin códigos para esa cuenta."""
    now = _now() if now is None else now
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return tr("unknown account")
        if now < float(a.get("locked_until") or 0):
            return tr("too many failed codes for {name}: none accepted for another {m} min", name=name,
                      m=int((float(a["locked_until"]) - now) // 60) + 1)
        counter = totp.counter_for(str(code or "").strip(), _secret_of(name), now)
        if counter is None or counter <= int(a.get("totp_counter", -1)):
            a["fails"] = int(a.get("fails") or 0) + 1
            locked = a["fails"] >= TOTP_FAILS_MAX
            if locked:
                a["locked_until"], a["fails"] = now + LOCK_S, 0
            _save(d)
            if locked:
                _record("account_locked_out", "high", tr("account {name}: too many failed codes, locked for 15 min",
                                                         name=name), account=name)
            return tr("wrong or already used code")
        a["totp_counter"], a["fails"] = counter, 0
        if a.get("status") == "pending":
            a["status"] = "active"
        _save(d)
    return None


# ── roles y permisos ─────────────────────────────────────────────────────────
def perms_of(a: dict | None) -> set[str]:
    if not a or a.get("status") == "disabled":
        return set()
    if a.get("role") in ("superadmin", "admin"):
        return set(PERMS)
    return {p for p in a.get("perms") or [] if p in PERMS}


def can_manage(actor: dict, target: dict) -> bool:
    """¿Puede `actor` crear, borrar o cambiar a `target`? El superadmin, a cualquiera por debajo; un admin, a los
    subadmins (de cualquiera); un subadmin, a nadie."""
    if actor is target or actor.get("name") == target.get("name"):
        return False
    if actor.get("role") == "superadmin":
        return target.get("role") != "superadmin"
    if actor.get("role") == "admin":
        return target.get("role") == "subadmin"
    return False


def warning(cfg: dict | None = None) -> str | None:
    """rc14: lo que `arx status` y el resumen diario recuerdan: sin superadmin todavía, o una sola persona."""
    d = load()["accounts"]
    if not d and lost():
        return tr("🚨 This server is governed by Arx accounts and their file is missing or damaged: nothing can be "
                  "authorized. Put /etc/arx/accounts.json back from a backup, or  sudo arx account init <name>")
    if not d:
        if (cfg if cfg is not None else config.load_config() or {}).get("auth_word"):
            return tr("⚠ No Arx accounts yet: the shared authorization word still works. Create the superadmin (its "
                      "own key, authenticator and recovery words):  sudo arx account init <name>")
        return None
    if len(d) == 1:
        return tr("⚠ Only one person governs Arx here: if they lose their phone and their recovery words, nobody "
                  "can. Invite an admin:  sudo arx account invite <name> --role admin")
    return None


# ── canales: Telegram y la consola hablan como UNA cuenta ────────────────────
CHANNELS = ("telegram", "console")


def channel_account(channel: str) -> str | None:
    """La cuenta que actúa por ese canal: la ligada (arx account channel) si sigue activa; si no, el superadmin.
    None sin cuentas (entonces vale el código del servidor de siempre)."""
    d = load()
    if not d["accounts"]:
        return None
    name = (d.get("channels") or {}).get(channel)
    a = d["accounts"].get(name) if name else None
    if a and a.get("status") == "active":
        return name
    return owner()


def bind_channel(channel: str, name: str) -> tuple[bool, str]:
    """Liga el canal a una cuenta activa. Quien lo pide ya pasó `authorize("configure", …)`."""
    if channel not in CHANNELS:
        return False, tr("unknown channel {c} (telegram or console)", c=channel)
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") != "active":
            return False, tr("no active account {name}", name=name)
        d.setdefault("channels", {})[channel] = name
        _save(d)
    _record("account_channel", "med", tr("{c} now acts as the account {name}", c=channel, name=name),
            account=name, channel=channel)
    return True, tr("{c} now acts as the account {name}: its codes and its permissions.", c=channel, name=name)


def channel_check(channel: str, perm: str, code: str | None = None, now: float | None = None) -> tuple[str | None, str | None]:
    """(None, cuenta) si la cuenta del canal tiene el permiso (y, si se da `code`, el código es suyo y nuevo);
    (por qué no, cuenta) si no. El permiso se mira ANTES que el código: un código no se gasta en lo que no se puede."""
    name = channel_account(channel)
    if name is None:
        return tr("no account"), None
    a = load()["accounts"].get(name)
    if perm not in perms_of(a):
        return tr("the account {a} has no «{p}» permission", a=name, p=perm), name
    if code is not None:
        why = check_code(name, code, now)
        if why:
            return why, name
    return None, name


def _record(kind: str, sev: str, detail: str, **extra) -> None:
    try:
        from arx.modules import response
        response.record({"kind": kind, "sev": sev, "detail": detail[:400], **extra})
    except Exception:  # noqa: BLE001
        pass


def _notify(text: str) -> None:
    try:
        from arx import notify
        notify.send(text, config.load_config())
    except Exception:  # noqa: BLE001
        pass


# ── crear, borrar, cambiar ───────────────────────────────────────────────────
def _new_account(name: str, display: str, role: str, perms, pw: str, by: str, language: str | None) -> tuple[dict, str, list]:
    secret = totp.new_secret()
    seed = new_seed(language)
    a = {"name": name, "display": str(display or name)[:DISPLAY_MAX], "role": role,
         "perms": sorted(p for p in (perms or []) if p in PERMS) if role == "subadmin" else [],
         "pw": hash_pw(pw), "seed": _seed_hash(seed_entropy(" ".join(seed))), "status": "pending",
         "created_at": _iso(_now()), "created_by": by}
    return a, secret, seed


def init_superadmin(name: str, display: str, pw: str, by: str = "setup",
                    language: str | None = None) -> tuple[bool, str, str | None, list | None]:
    """La primera cuenta: el superadmin. (hecho, motivo, secreto TOTP, semilla). Queda «pendiente» hasta su primer
    código válido."""
    problem = name_problem(name) or password_problem(pw, name)
    if problem:
        return False, problem, None, None
    was_lost = lost()
    with config.locked("accounts"):
        d = load()
        if d["accounts"]:
            return False, tr("there are already accounts: the superadmin is {o}", o=owner() or "?"), None, None
        a, secret, seed = _new_account(name, display, "superadmin", [], pw, by, language)
        d["accounts"][name] = a
        _set_secret(name, secret)
        _save(d)
    cfg = config.load_config() or {}
    cfg.pop("auth_word", None)            # la palabra deja de existir: nada vuelve a ella
    cfg.setdefault("accounts_since", _iso(_now()))
    config.save_config(cfg)
    if was_lost:   # recrear el superadmin tras perder accounts.json: root puede, pero nunca en silencio
        _record("accounts_recreated", "crit", tr("the Arx accounts file was lost or emptied and {name} was created as "
                                                  "the new superadmin (by {by})", name=name, by=by), account=name)
        _notify(tr("🚨 Arx: the accounts file was lost or emptied and {name} was created as the new superadmin. If it "
                   "wasn't you, someone with root is taking over Arx on this server.", name=name))
    else:
        _record("account_created", "med", tr("account {name} created as superadmin (by {by})", name=name, by=by),
                account=name, role="superadmin")
    return True, "", secret, seed


INVITE_TTL_S = 48 * 3600


def invite(actor_name: str, name: str, display: str, role: str, perms, now: float | None = None) -> tuple[bool, str]:
    """Invita a alguien: crea la cuenta «invitada» con un código de alta de un solo uso (48 h). Quien la crea nunca
    conoce la clave de la otra persona: ella la elige en `arx account enroll`, con su autenticador y su semilla.
    Devuelve (hecho, código o motivo)."""
    now = _now() if now is None else now
    if role not in ("admin", "subadmin"):
        return False, tr("the role is admin or subadmin (there is only one superadmin: use transfer)")
    problem = name_problem(name)
    if problem:
        return False, problem
    code = "-".join(secrets.token_hex(2).upper() for _ in range(3))
    with config.locked("accounts"):
        d = load()
        actor = d["accounts"].get(actor_name)
        if not actor or not can_manage(actor, {"name": name, "role": role}):
            return False, tr("{actor} cannot create a {role} account", actor=actor_name, role=role)
        if name in d["accounts"]:
            return False, tr("the account {name} already exists", name=name)
        d["accounts"][name] = {"name": name, "display": str(display or name)[:DISPLAY_MAX], "role": role,
                               "perms": sorted(p for p in (perms or []) if p in PERMS) if role == "subadmin" else [],
                               "status": "invited", "invite": hash_pw(code.replace("-", "")),
                               "invite_until": now + INVITE_TTL_S, "created_at": _iso(now), "created_by": actor_name}
        _save(d)
    _record("account_invited", "med", tr("account {name} ({role}) invited by {actor}", name=name, role=role,
                                          actor=actor_name), account=name, role=role, by=actor_name)
    _notify(tr("👤 Arx: {actor} invited {name} as {role}.", actor=actor_name, name=name, role=role))
    return True, code


def enroll(name: str, code: str, pw: str, language: str | None = None,
           now: float | None = None) -> tuple[bool, str, str | None, list | None]:
    """La persona invitada completa su alta: el código de alta, su clave; recibe su TOTP y su semilla."""
    now = _now() if now is None else now
    problem = password_problem(pw, name)
    if problem:
        return False, problem, None, None
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") != "invited":
            return False, tr("there is no invitation for {name}", name=name), None, None
        if now > float(a.get("invite_until") or 0) or not verify_pw(str(code or "").replace("-", "").upper(),
                                                                    a.get("invite")):
            a["invite_fails"] = int(a.get("invite_fails") or 0) + 1
            if a["invite_fails"] >= TOTP_FAILS_MAX:
                a["status"] = "disabled"
            _save(d)
            return False, tr("wrong or expired enrollment code"), None, None
        secret, seed = totp.new_secret(), new_seed(language)
        a.update(pw=hash_pw(pw), seed=_seed_hash(seed_entropy(" ".join(seed))), status="pending")
        for k in ("invite", "invite_until", "invite_fails"):
            a.pop(k, None)
        _set_secret(name, secret)
        _save(d)
    _record("account_enrolled", "med", tr("account {name} completed its enrollment", name=name), account=name)
    # revisión rc14 (pista D, B7): quien invita ve el código de alta; que todos sepan cuándo se completó, por si no fue
    # la persona invitada (entonces no puede entrar y debe pedir otra invitación)
    _notify(tr("👤 Arx: the account {name} completed its enrollment. If {name} did not do it just now, remove the account "
               "and invite again.", name=name))
    return True, "", secret, seed


def add(actor_name: str, name: str, display: str, role: str, perms, pw: str,
        language: str | None = None) -> tuple[bool, str, str | None, list | None]:
    """Una cuenta nueva por debajo de `actor_name` (ya autenticado con clave + TOTP por quien llama), con la clave ya
    elegida (instalaciones desatendidas; en la terminal, `invite` + `enroll`)."""
    if role not in ("admin", "subadmin"):
        return False, tr("the role is admin or subadmin (there is only one superadmin: use transfer)"), None, None
    problem = name_problem(name) or password_problem(pw, name)
    if problem:
        return False, problem, None, None
    with config.locked("accounts"):
        d = load()
        actor = d["accounts"].get(actor_name)
        if not actor or not can_manage(actor, {"name": name, "role": role}):
            return False, tr("{actor} cannot create a {role} account", actor=actor_name, role=role), None, None
        if name in d["accounts"]:
            return False, tr("the account {name} already exists", name=name), None, None
        a, secret, seed = _new_account(name, display, role, perms, pw, actor_name, language)
        d["accounts"][name] = a
        _set_secret(name, secret)
        _save(d)
    _record("account_created", "med", tr("account {name} created as {role} by {actor}", name=name, role=role,
                                          actor=actor_name), account=name, role=role, by=actor_name)
    _notify(tr("👤 Arx: {actor} created the account {name} ({role}).", actor=actor_name, name=name, role=role))
    return True, "", secret, seed


def remove(actor_name: str, name: str) -> tuple[bool, str]:
    with config.locked("accounts"):
        d = load()
        actor, target = d["accounts"].get(actor_name), d["accounts"].get(name)
        if not target:
            return False, tr("no account {name}", name=name)
        if not actor or not can_manage(actor, target):
            return False, tr("{actor} cannot remove {name}", actor=actor_name, name=name)
        d["accounts"].pop(name)
        for c in [c for c, n in (d.get("channels") or {}).items() if n == name]:
            d["channels"].pop(c)          # el canal vuelve al superadmin
        _save(d)
    _set_secret(name, None)
    _drop_devices_of(name)
    _record("account_removed", "med", tr("account {name} removed by {actor}", name=name, actor=actor_name),
            account=name, by=actor_name)
    _notify(tr("👤 Arx: {actor} removed the account {name}.", actor=actor_name, name=name))
    return True, tr("account {name} removed", name=name)


def set_perms(actor_name: str, name: str, perms) -> tuple[bool, str]:
    perms = sorted({p for p in perms or [] if p in PERMS})
    with config.locked("accounts"):
        d = load()
        actor, target = d["accounts"].get(actor_name), d["accounts"].get(name)
        if not target or target.get("role") != "subadmin":
            return False, tr("only a subadmin has a list of permissions")
        if not actor or not can_manage(actor, target):
            return False, tr("{actor} cannot change {name}", actor=actor_name, name=name)
        old = list(target.get("perms") or [])
        target["perms"] = perms
        _save(d)
    _record("account_perms", "med", tr("permissions of {name}: {old} → {new} (by {actor})", name=name,
                                        old=",".join(old) or "—", new=",".join(perms) or "—", actor=actor_name),
            account=name, by=actor_name)
    return True, tr("permissions of {name}: {p}", name=name, p=", ".join(perms) or "—")


def _drop_devices_of(name: str) -> None:
    try:
        from arx.modules import remote
        d = remote.load()
        gone = [did for did, dev in d["devices"].items() if dev.get("account") == name]
        for did in gone:
            remote.remove_device(did)
    except Exception:  # noqa: BLE001
        pass


# ── sucesión ─────────────────────────────────────────────────────────────────
def transfer_start(owner_name: str, to: str, now: float | None = None) -> tuple[bool, str]:
    now = _now() if now is None else now
    with config.locked("accounts"):
        d = load()
        o, t = d["accounts"].get(owner_name), d["accounts"].get(to)
        if not o or o.get("role") != "superadmin":
            return False, tr("only the superadmin can hand over the role")
        if not t or t.get("role") != "admin" or t.get("status") != "active":
            return False, tr("the role goes to an active admin account")
        d["transfer"] = {"from": owner_name, "to": to, "at": now, "until": now + TRANSFER_TTL_S}
        _save(d)
    _record("account_transfer_started", "high", tr("{o} offered the superadmin role to {t}", o=owner_name, t=to))
    _notify(tr("👑 Arx: {o} offered the superadmin role to {t}. It takes effect when {t} accepts (24 h).",
               o=owner_name, t=to))
    return True, tr("offered to {t}: it takes effect when {t} accepts with their key and code (24 h)", t=to)


def transfer_accept(to: str, now: float | None = None) -> tuple[bool, str]:
    now = _now() if now is None else now
    with config.locked("accounts"):
        d = load()
        tr_ = d.get("transfer") or {}
        if tr_.get("to") != to or now > float(tr_.get("until") or 0):
            return False, tr("there is no role handover waiting for {t}", t=to)
        old = d["accounts"].get(tr_["from"])
        d["accounts"][to]["role"] = "superadmin"
        if old:
            old["role"] = "admin"
        d.pop("transfer", None)
        d.pop("claims", None)
        _save(d)
    _record("account_transfer_done", "high", tr("{t} is now the superadmin (handed over by {o})", t=to, o=tr_["from"]))
    _notify(tr("👑 Arx: {t} is now the superadmin; {o} stays as admin.", t=to, o=tr_["from"]))
    return True, tr("you are now the superadmin; {o} stays as admin", o=tr_["from"])


def claim(admin_name: str, now: float | None = None) -> tuple[bool, str]:
    """Sucesión de emergencia: hacen falta EMERGENCY_ADMINS admins distintos; a las 72 h de la segunda petición, el
    puesto pasa al primero que lo pidió, salvo veto del superadmin."""
    now = _now() if now is None else now
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(admin_name)
        if not a or a.get("role") != "admin" or a.get("status") != "active":
            return False, tr("only an active admin can ask for the superadmin role")
        c = d.setdefault("claims", {"by": [], "first": admin_name, "since": None})
        if admin_name not in c["by"]:
            c["by"].append(admin_name)
        if len(c["by"]) >= EMERGENCY_ADMINS and not c.get("since"):
            c["since"] = now
            c["since_o"] = obstime.mark_at(now)   # 0.1.2 · estado (R): las 72 h, también en tiempo observado
        _save(d)
    due = c.get("since")
    _record("account_claim", "high", tr("{a} asked for the superadmin role ({n}/{m})", a=admin_name, n=len(c["by"]),
                                        m=EMERGENCY_ADMINS))
    _notify(tr("🚨 Arx: {a} asks for the superadmin role ({n} of {m} admins). The superadmin can veto it with  "
               "arx account veto", a=admin_name, n=len(c["by"]), m=EMERGENCY_ADMINS)
            + ("\n" + tr("It passes at {at} UTC unless vetoed.", at=_iso(float(due) + EMERGENCY_WAIT_S)) if due else ""))
    return True, tr("noted ({n} of {m} admins)", n=len(c["by"]), m=EMERGENCY_ADMINS)


def veto(owner_name: str) -> tuple[bool, str]:
    with config.locked("accounts"):
        d = load()
        if (d["accounts"].get(owner_name) or {}).get("role") != "superadmin":
            return False, tr("only the superadmin can veto")
        had = d.pop("claims", None)
        _save(d)
    if not had:
        return False, tr("nobody is asking for the role")
    _record("account_claim_vetoed", "high", tr("the superadmin {o} vetoed the claim for the role", o=owner_name))
    _notify(tr("👑 Arx: {o} vetoed the claim for the superadmin role.", o=owner_name))
    return True, tr("vetoed")


def process_claims(now: float | None = None) -> str | None:
    """En el bucle del guardián: si una petición de emergencia cumplió su plazo sin veto, el puesto pasa."""
    now = _now() if now is None else now
    with config.locked("accounts"):
        d = load()
        c = d.get("claims") or {}
        # 0.1.2 · estado (revisión R y N10): un salto del reloj de 72 h completaba la sucesión sin veto. Con una marca
        # de tiempo observado de esta época, decide SOLO ella (el que no mueve ningún salto, en ningún sentido: con el
        # mínimo de las dos, un reloj atrasado un año la bloqueaba para siempre); sin marca, la pared, como antes
        if not c.get("since"):
            return None
        waited = obstime.elapsed(c.get("since_o"))
        if waited is None:
            waited = now - float(c["since"])
        if waited < EMERGENCY_WAIT_S:
            return None
        new = c.get("first")
        if (d["accounts"].get(new) or {}).get("role") != "admin":
            d.pop("claims", None)
            _save(d)
            return None
        for a in d["accounts"].values():
            if a.get("role") == "superadmin":
                a["role"] = "admin"
        d["accounts"][new]["role"] = "superadmin"
        d.pop("claims", None)
        _save(d)
    _record("account_succession", "crit", tr("emergency succession: {n} is now the superadmin", n=new))
    _notify(tr("👑 Arx: emergency succession done, {n} is now the superadmin.", n=new))
    return new


# ── recuperar ────────────────────────────────────────────────────────────────
def recover(name: str, seed_text: str, new_pw: str, language: str | None = None) -> tuple[bool, str, str | None, list | None]:
    """Con la semilla (y root en el servidor, lo comprueba quien llama): clave nueva, TOTP nuevo y semilla nueva."""
    problem = password_problem(new_pw, name)
    if problem:
        return False, problem, None, None
    ent = seed_entropy(seed_text)
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return False, tr("no account {name}", name=name), None, None
        if ent is None or not verify_pw(ent.hex(), a.get("seed")):
            a["seed_fails"] = int(a.get("seed_fails") or 0) + 1
            _save(d)
            _record("account_recover_failed", "high", tr("account {name}: wrong recovery seed", name=name), account=name)
            return False, tr("the recovery words do not match"), None, None
        secret, seed = totp.new_secret(), new_seed(language)
        a.update(pw=hash_pw(new_pw), seed=_seed_hash(seed_entropy(" ".join(seed))), status="pending",
                 totp_counter=-1, fails=0, locked_until=0, seed_fails=0, recovered_at=_iso(_now()))
        _set_secret(name, secret)
        _save(d)
    _record("account_recovered", "high", tr("account {name} recovered with its seed: new key, new code, new seed",
                                            name=name), account=name)
    _notify(tr("🔑 Arx: the account {name} was recovered with its seed (new key, new authenticator code, new seed). "
               "If it was not you, act now.", name=name))
    return True, "", secret, seed


def passwd(name: str, new_pw: str) -> tuple[bool, str]:
    problem = password_problem(new_pw, name)
    if problem:
        return False, problem
    with config.locked("accounts"):
        d = load()
        if name not in d["accounts"]:
            return False, tr("no account {name}", name=name)
        d["accounts"][name]["pw"] = hash_pw(new_pw)
        _save(d)
    _record("account_passwd", "med", tr("account {name} changed its security key", name=name), account=name)
    return True, tr("security key changed")


# ── autorizar (lo usan todos los comandos que aflojan o cambian algo) ────────
class Denied(Exception):
    pass


def _lost_alarm(action: str) -> None:
    print(tr("⛔ This server is governed by Arx accounts and their file is missing or damaged (/etc/arx/accounts.json): "
             "nothing can be authorized. Put it back from a backup, or create the superadmin again with  sudo arx "
             "account init <name>  (every channel is told)."))
    _record("accounts_missing", "crit", tr("the Arx accounts file is missing or damaged; refused: {action}",
                                           action=action))


def authenticate(name: str, pw: str, code: str | None) -> str | None:
    """None si la cuenta, su clave y su código valen; si no, por qué. Gasta el código. El código es siempre obligatorio:
    no existe (ni debe existir) un camino sin autenticador (0.1.1: fuera el parámetro `need_code`, que nadie usaba)."""
    a = load()["accounts"].get(name)
    if not a or a.get("status") == "disabled":
        return tr("unknown or disabled account")
    if not verify_pw(pw, a.get("pw")):
        _record("account_auth_failed", "high", tr("account {name}: wrong security key", name=name), account=name)
        return tr("wrong key")
    return check_code(name, code or "")


_PRE: list[str] = []


class preauthorized:
    """Dentro de una sesión ya autenticada (`arx remote`: llave + código + clave de la cuenta), los comandos no vuelven a
    preguntar: `authorize` responde con esa cuenta, y solo para lo que su rol permite."""

    def __init__(self, name: str):
        self.name = name

    def __enter__(self):
        _PRE.append(self.name)
        return self

    def __exit__(self, *exc):
        _PRE.pop()


def _input(prompt: str) -> str:
    """Una respuesta de la terminal; sin entrada (un script, </dev/null) es «nada», nunca una traza."""
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def authorize(perm: str, action: str, *, ask=None, ask_secret=None, name: str | None = None) -> str | None:
    """Quién autoriza `action` (que pide el permiso `perm`): el nombre de la cuenta, «word» (sin cuentas todavía: la
    palabra de siempre) o None, tras explicar por qué no. En la terminal pregunta la cuenta, su clave y su código."""
    import os
    if _PRE:
        a = load()["accounts"].get(_PRE[-1])
        if a and perm in perms_of(a):
            _record("account_authorized", "info", tr("{name} authorized: {action}", name=_PRE[-1], action=action),
                    account=_PRE[-1], perm=perm, via="session")
            return _PRE[-1]
        print(tr("⛔ {name} has no «{perm}» permission for this", name=_PRE[-1], perm=perm))
        return None
    ask = ask or _input
    ask_secret = ask_secret or config.read_word
    if not exist():
        cfg = config.load_config()
        if not cfg.get("auth_word"):
            print(tr("No authorization word configured. Run:  arx setup"))
            return None
        if not config.verify_word(ask_secret(tr("Authorization word: ")), cfg.get("auth_word", {})):
            print(tr("Wrong word. Nothing was done."))
            return None
        return "word"
    if lost():
        _lost_alarm(action)
        return None
    name = name or os.environ.get("ARX_ACCOUNT") or ask(tr("Arx account: ")).strip()
    a = load()["accounts"].get(name)
    if not a:
        print(tr("unknown account"))
        return None
    if perm not in perms_of(a):
        _record("account_denied", "med", tr("{name} has no «{perm}» permission for {action}", name=name, perm=perm,
                                            action=action), account=name)
        print(tr("⛔ {name} has no «{perm}» permission for this", name=name, perm=perm))
        return None
    pw = ask_secret(tr("Security key: "))
    code = ask(tr("Authenticator code: ")).strip()
    problem = authenticate(name, pw, code)
    if problem:
        print("⛔ " + problem)
        return None
    _record("account_authorized", "info", tr("{name} authorized: {action}", name=name, action=action), account=name,
            perm=perm)
    return name


# ── para la autoprotección (el gate comprueba con la foto de SU arranque) ────
def snapshot() -> dict:
    """Lo que el gate guarda al arrancar: claves (hash), roles, permisos y secretos TOTP. Un root que edite después
    accounts.json no abre nada con eso: el gate solo adopta la foto nueva tras una apertura válida con la anterior."""
    d = load()
    sec = config.load_secrets().get("accounts_totp") or {}
    return {"accounts": {n: {k: a.get(k) for k in ("pw", "role", "perms", "status")} for n, a in d["accounts"].items()},
            "secrets": {n: v for n, v in sec.items() if n in d["accounts"]}}


def snapshot_print(snap: dict | None) -> str | None:
    import json
    accts = (snap or {}).get("accounts") or {}
    if not accts:
        return None
    raw = json.dumps({n: [a.get("pw"), a.get("role"), a.get("perms")] for n, a in sorted(accts.items())}, sort_keys=True)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


GATE_FAILS_MAX = 5


def revoked(snap: dict, disk: dict | None, name: str, perm: str) -> bool:
    """¿Lo de ahora en disco le quita a esa cuenta lo que la foto le daba? (borrada, deshabilitada, sin el permiso, o
    con otra clave u otro TOTP). En la COMPROBACIÓN, quitar se respeta en el acto y lo de disco nunca abre nada. Lo que
    se añade en disco lo toma el gate solo al adoptar la foto nueva, tras una apertura o un refresh válidos de una
    cuenta que ya conocía (y el refresh nunca añade cuentas). Revisión rc14 (pista D, B1 y HZ#3)."""
    if disk is None:
        return False
    a, d = (snap.get("accounts") or {}).get(name) or {}, (disk.get("accounts") or {}).get(name)
    if not d or d.get("status") == "disabled" or perm not in perms_of(d):
        return True
    return d.get("pw") != a.get("pw") or (disk.get("secrets") or {}).get(name) != (snap.get("secrets") or {}).get(name)


def check_against(snap: dict, name: str, key: str, code: str, perm: str, counters: dict,
                  now: float | None = None, disk: dict | None = None, fails: dict | None = None) -> str | None:
    """La comprobación del gate, contra SU foto y SU contador de códigos; `disk` (lo de ahora) solo puede quitar.
    `fails`: el bloqueo del gate, como el de la terminal: 5 fallos, 15 min sin probar esa cuenta. None si vale."""
    now = _now() if now is None else now
    fails = {} if fails is None else fails
    f = fails.get(name) or [0, 0.0]
    if now < f[1]:
        return "locked"
    a = (snap.get("accounts") or {}).get(name)
    if not a or a.get("status") == "disabled" or perm not in perms_of(a) or revoked(snap, disk, name, perm):
        return "account"

    def fail(why: str) -> str:
        n = f[0] + 1
        fails[name] = [0, now + LOCK_S] if n >= GATE_FAILS_MAX else [n, 0.0]
        return why
    if not verify_pw(key, a.get("pw")):
        return fail("key")
    counter = totp.counter_for(str(code or ""), (snap.get("secrets") or {}).get(name, ""), now)
    if counter is None or counter <= int(counters.get(name, -1)):
        return fail("code")
    counters[name] = counter
    fails.pop(name, None)
    return None


def authorize_creds(perm: str, action: str, ask=None, ask_secret=None) -> tuple | None:
    """Como `authorize`, pero devuelve lo escrito para pasárselo al gate: (cuenta, clave, código) o ("word", palabra,
    None) sin cuentas todavía. None si no se autoriza."""
    import os
    ask = ask or _input
    ask_secret = ask_secret or config.read_word
    if not exist():
        cfg = config.load_config()
        if not cfg.get("auth_word"):
            print(tr("No authorization word configured. Run:  arx setup"))
            return None
        w = ask_secret(tr("Authorization word: "))
        if not config.verify_word(w, cfg.get("auth_word", {})):
            print(tr("Wrong word. Nothing was done."))
            return None
        return ("word", w, None)
    if lost():
        _lost_alarm(action)
        return None
    name = os.environ.get("ARX_ACCOUNT") or ask(tr("Arx account: ")).strip()
    a = load()["accounts"].get(name)
    if not a or perm not in perms_of(a):
        print(tr("⛔ {name} has no «{perm}» permission for this", name=name, perm=perm))
        return None
    key = ask_secret(tr("Security key: "))
    code = ask(tr("Authenticator code: ")).strip()
    problem = authenticate(name, key, code)
    if problem:
        print("⛔ " + problem)
        return None
    _record("account_authorized", "info", tr("{name} authorized: {action}", name=name, action=action), account=name,
            perm=perm)
    return (name, key, code)
