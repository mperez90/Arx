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

Revisión 0.1.2 (01-H1): cada cuenta puede tener además una o varias LLAVES (una llave SSH ed25519/ecdsa o, mejor,
una de hardware FIDO2): el servidor guarda solo la mitad pública, y lo crítico (abrir la autoprotección, la
configuración, las cuentas, quitar o bajar Arx) pide la clave y una firma de esa llave sobre un desafío. El TOTP sigue
siendo obligatorio para todo lo demás y para las cuentas que aún no tienen llave.

Límite honesto: estas cuentas gobiernan lo que se hace CON Arx. Root en el servidor puede leer sus ficheros, y entre
ellos está el secreto del TOTP: frente a un root hostil, una cuenta SIN llave vale lo que tarde en romperse su clave
(scrypt) fuera de línea. Con la autoprotección puesta, root no puede parar Arx sin la clave de una cuenta con
«maintain»; con una llave dada de alta, tampoco con la clave: le falta la firma, y ese secreto no está en el servidor.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
import unicodedata

from arx import config, sshsig, throttle, totp
from arx.i18n import lang, tr

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
RESERVED = frozenset({"root", "arx", "system", "admin", "superadmin", "daemon", "nobody", "arx-admin", "everyone"})
ROLES = ("superadmin", "admin", "subadmin")
PERMS = ("read", "operate", "decide", "maintain", "configure")
PW_MIN, PW_MAX = 12, 128
DISPLAY_MAX = 64
TOTP_FAILS_MAX = 5   # intentos de un código de alta antes de anular la invitación
LOCAL = "local"      # el canal de la terminal del servidor (root): su propio contador, sin tope duro
SEED_WORDS = 12
TRANSFER_TTL_S = 24 * 3600
EMERGENCY_WAIT_S = 72 * 3600
EMERGENCY_ADMINS = 2
# Revisión 0.1.2 (01-H1): N=2^17, r=8, p=1 es el mínimo de OWASP (Password Storage Cheat Sheet) para scrypt: 128 MiB por
# intento, unas cuatro veces más caro de romper fuera de línea que el 2^15 de antes. Las claves guardadas con menos se
# vuelven a guardar con este coste en el siguiente acceso válido (`_rehash_if_weak`), sin que la persona haga nada.
SCRYPT_N = 2 ** 17
SCRYPT_N_MAX = 2 ** 18     # lo más que se acepta LEER de un fichero (un N enorme escrito a mano agotaría la memoria)
KEYS_MAX = 5               # llaves por cuenta
CHALLENGE_TTL_S = 300      # firmar a mano lleva su tiempo: copiar, tocar la llave, pegar
# lo que pide la firma de una llave cuando la cuenta tiene alguna: lo que debilita a Arx mismo. «accounts» es la
# gestión de cuentas (`arx account …`), que no mira un permiso sino el rol
CRITICAL = ("maintain", "configure", "accounts")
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
def clean_name(name) -> str:
    """El nombre tal como se guarda: sin espacios ni saltos de línea alrededor. Revisión 0.1.2 (07-#5): un fichero de
    respuestas con "admin_name": "ana\n" creaba la cuenta «ana\n», que nadie podía escribir después."""
    return str(name or "").strip()


def name_problem(name: str) -> str | None:
    # fullmatch: con `match`, el «$» casaba antes de un salto de línea final y «root\n» pasaba (07-#5)
    if not NAME_RE.fullmatch(str(name or "")):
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


def _maxmem(n: int, r: int, p: int) -> int:
    """La memoria que OpenSSL necesita para esos parámetros (128·r·(N+2) + 128·r·p), con un margen."""
    return 128 * r * (n + 2) + 128 * r * p + (1 << 20)


def hash_pw(pw: str) -> dict:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=SCRYPT_N, r=8, p=1, dklen=32, maxmem=_maxmem(SCRYPT_N, 8, 1))
    return {"algo": "scrypt", "n": SCRYPT_N, "r": 8, "p": 1, "salt": salt.hex(), "hash": h.hex()}


def verify_pw(pw: str, stored: dict | None) -> bool:
    if not isinstance(stored, dict) or stored.get("algo") != "scrypt":
        return False
    try:
        n, r, p = int(stored["n"]), int(stored["r"]), int(stored["p"])
        # lo guardado lo pudo escribir cualquiera con root: parámetros dentro de lo que Arx escribe, nada más
        if not (2 <= n <= SCRYPT_N_MAX and n & (n - 1) == 0 and r == 8 and 1 <= p <= 4):
            return False
        h = hashlib.scrypt(str(pw or "").encode(), salt=bytes.fromhex(stored["salt"]), n=n, r=r, p=p, dklen=32,
                           maxmem=_maxmem(n, r, p))
    except (KeyError, ValueError, TypeError, MemoryError):
        return False
    return hmac.compare_digest(h.hex(), str(stored.get("hash")))


def weak_hash(stored: dict | None) -> bool:
    """¿Esa clave se guardó con menos coste que el de ahora?"""
    try:
        return isinstance(stored, dict) and int(stored.get("n") or 0) < SCRYPT_N
    except (TypeError, ValueError):
        return False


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
def _wait_text(t: int) -> str:
    return tr("{n} s", n=t) if t < 90 else tr("{n} min", n=(t + 59) // 60)


def _blocked_text(name: str, channel: str, block: tuple[str, int]) -> str:
    kind, left = block
    if kind == "closed":
        return tr("{channel} is closed for {name} until {date} UTC ({n} failed attempts in {d} days). Reopen it on "
                  "the server:  sudo arx account reopen {name} {channel}", channel=channel, name=name,
                  date=time.strftime("%Y-%m-%d %H:%M", time.gmtime(_now() + left)), n=throttle.WINDOW_MAX,
                  d=throttle.WINDOW_DAYS)
    return tr("too many failed attempts for {name}: wait {t} and try again", name=name, t=_wait_text(left))


def _entry(a: dict, channel: str) -> dict:
    """El estado de fallos de esa cuenta por ese canal (revisión 0.1.2, 01-M1: uno por canal, nunca compartido)."""
    box = a.get("throttle")
    if not isinstance(box, dict):
        box = a["throttle"] = {}
    e = box.get(channel)
    if not isinstance(e, dict):
        e = box[channel] = {}
    return e


def _note_failure(name: str, channel: str, e: dict, now: float) -> list[tuple]:
    """Apunta un fallo. Devuelve lo que hay que registrar y avisar (fuera del cerrojo)."""
    wait = throttle.fail(e, now)
    out = []
    if channel != LOCAL and throttle.recent(e, now) == throttle.WINDOW_MAX:
        out.append(("account_channel_closed", "crit",
                    tr("account {name}: {n} failed attempts through {channel} in {d} days; that channel is closed for "
                       "it until someone reopens it on the server", name=name, n=throttle.WINDOW_MAX, channel=channel,
                       d=throttle.WINDOW_DAYS), True))
    elif wait and e.get("streak") in (throttle.FREE + 1, throttle.FREE + 6):   # la primera espera y la máxima
        out.append(("account_locked_out", "high",
                    tr("account {name}: {n} failed attempts in a row through {channel}; next try in {t}", name=name,
                       n=e.get("streak"), channel=channel, t=_wait_text(wait)), False))
    return out


def _tell(name: str, channel: str, notes: list[tuple]) -> None:
    for kind, sev, detail, loud in notes:
        _record(kind, sev, detail, account=name, channel=channel)
        if loud:
            _notify("🚨 Arx: " + detail + ".")


def _channel_kind(channel: str) -> str:
    """«remote:0a1b2c3d» → «remote»: el estado es por equipo; los mensajes y `reopen` hablan del canal."""
    return str(channel).split(":", 1)[0]


def check_code(name: str, code: str, now: float | None = None, channel: str = LOCAL) -> str | None:
    """None si el código de esa cuenta vale (y lo gasta); si no, por qué. Los fallos cuentan por (cuenta, canal): un
    canal en espera no afecta a los demás, y un código rechazado por la espera no se gasta."""
    now = _now() if now is None else now
    notes: list[tuple] = []
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return tr("unknown account")
        e = _entry(a, channel)
        block = throttle.blocked(e, now, hard=channel != LOCAL)
        if block:
            return _blocked_text(name, channel, block)
        counter = totp.counter_for(str(code or "").strip(), _secret_of(name), now)
        failed = counter is None or counter <= int(a.get("totp_counter", -1))
        if failed:
            notes = _note_failure(name, channel, e, now)
        else:
            a["totp_counter"] = counter
            throttle.ok(e)
            if a.get("status") == "pending":
                a["status"] = "active"
        _save(d)
    if failed:
        _tell(name, channel, notes)
        return tr("wrong or already used code")
    return None


def reopen(name: str, channel: str | None = None) -> tuple[bool, str]:
    """Reabre para esa cuenta un canal cerrado por fallos (o todos). Quien lo pide ya se autenticó en la terminal."""
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return False, tr("no account {name}", name=name)
        box = a.get("throttle") if isinstance(a.get("throttle"), dict) else {}
        gone = [c for c in box if channel is None or c == channel or _channel_kind(c) == channel]
        for c in gone:
            box.pop(c, None)
        _save(d)
    what = channel or tr("every channel")
    _record("account_channel_reopened", "med", tr("account {name}: {channel} reopened after failed attempts", name=name,
                                                  channel=what), account=name, channel=channel)
    return True, tr("{channel} is open again for {name}", channel=what, name=name)


# ── llaves de cuenta: el factor cuyo secreto no está en el servidor (01-H1) ──
def keys_of(a: dict | None) -> list[dict]:
    return [k for k in (a or {}).get("keys") or [] if isinstance(k, dict) and isinstance(k.get("blob"), str)]


def needs_key(a: dict | None, perm: str | None) -> bool:
    """¿Esa cuenta tiene que firmar con su llave para esto? Sí, si tiene alguna y es de lo crítico."""
    return perm in CRITICAL and bool(keys_of(a))


def key_id(blob_b64: str) -> str:
    return hashlib.sha256(base64.b64decode(blob_b64)).hexdigest()[:8]


def parse_key(line: str) -> tuple[dict | None, str]:
    """(llave, "") de una línea .pub aceptada, o (None, motivo traducido)."""
    try:
        return sshsig.parse_public(line), ""
    except ValueError as e:
        why = str(e)
        if why == "type":
            return None, tr("not an accepted public key: ssh-ed25519, ecdsa-sha2-nistp256 or a FIDO2 key "
                            "(sk-ssh-ed25519, sk-ecdsa-sha2-nistp256)")
        if why == "base64":
            return None, tr("the key is not valid base64")
        return None, tr("that is not a valid public key ({why})", why=why)


def key_add(name: str, line: str, label: str = "", pin: bool = False) -> tuple[bool, str]:
    """Da de alta una llave pública en la cuenta. Quien llama ya autenticó a la cuenta y comprobó una firma de prueba
    hecha con ESA llave (nadie se queda fuera por dar de alta una llave que no sabe usar). Devuelve (hecho, id o
    motivo)."""
    k, why = parse_key(line)
    if k is None:
        return False, why
    if pin and not k["hardware"]:
        return False, tr("only a FIDO2 hardware key can require its PIN")
    kid = key_id(k["blob"])
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") not in ("active", "pending"):
            return False, tr("no active account {name}", name=name)
        for other, oa in d["accounts"].items():
            if any(x.get("blob") == k["blob"] for x in keys_of(oa)):
                return False, tr("that key is already enrolled (account {name})", name=other)
        if len(keys_of(a)) >= KEYS_MAX:
            return False, tr("an account holds up to {n} keys: remove one first", n=KEYS_MAX)
        a["keys"] = keys_of(a) + [{"id": kid, "type": k["type"], "blob": k["blob"], "fp": k["fp"],
                                   "label": " ".join(str(label or k["comment"] or "").split())[:40],
                                   "pin": bool(pin), "added_at": _iso(_now())}]
        _save(d)
    _record("account_key_added", "high", tr("account {name}: key {id} enrolled ({type}, {fp})", name=name, id=kid,
                                            type=k["type"], fp=k["fp"]), account=name, key=kid)
    _notify(tr("🔑 Arx: the account {name} enrolled a key ({type}, {fp}). From now on its critical actions need a "
               "signature from it. If it was not {name}, act now.", name=name, type=k["type"], fp=k["fp"]))
    return True, kid


def key_remove(name: str, kid: str) -> tuple[bool, str]:
    """Quita una llave. Quitar la última devuelve a la cuenta al TOTP para todo: se avisa alto y claro."""
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return False, tr("no account {name}", name=name)
        keep = [k for k in keys_of(a) if k.get("id") != kid]
        if len(keep) == len(keys_of(a)):
            return False, tr("the account {name} has no key {id}", name=name, id=kid)
        a["keys"] = keep
        _save(d)
    _record("account_key_removed", "high", tr("account {name}: key {id} removed ({n} left)", name=name, id=kid,
                                              n=len(keep)), account=name, key=kid)
    _notify(tr("🔑 Arx: a key of the account {name} was removed ({n} left).", name=name, n=len(keep))
            + ("" if keep else " " + tr("Its critical actions are back to the authenticator code, which does not "
                                        "resist root on the server.")))
    return True, tr("key {id} removed", id=kid)


def keyless() -> list[str]:
    """Las cuentas activas que pueden hacer algo crítico y no tienen llave: su segundo factor para eso es el TOTP,
    cuyo secreto está en el servidor."""
    return sorted(n for n, a in load()["accounts"].items()
                  if a.get("status") in ("active", "pending") and not keys_of(a)
                  and perms_of(a) & {"maintain", "configure"})


def key_warning() -> str | None:
    names = keyless()
    if not names:
        return None
    return tr("⚠ Without a key: {names}. For what is critical their second factor is the 6-digit code, whose secret is "
              "on this server: root could compute it. Each of them:  sudo arx account key add  (an SSH key or, better, "
              "a FIDO2 hardware key)", names=", ".join(names))


def _host() -> str:
    import socket
    return re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname() or "host")[:64] or "host"


def _slug(action: str) -> str:
    """La acción, en una palabra que cabe entre comillas simples en cualquier shell (el desafío se copia y se pega)."""
    return re.sub(r"[^a-z0-9._:/-]+", "-", str(action or "").lower()).strip("-")[:60] or "action"


def challenge(name: str, perm: str, action: str, now: float | None = None, nonce: str | None = None) -> dict:
    """El desafío que firma la llave: una línea legible que dice para qué es (quien firma lo ve), con un número que no
    se repite y un plazo. Solo vale para esa cuenta, esa acción, este servidor y una vez."""
    now = _now() if now is None else now
    nonce = nonce or secrets.token_hex(16)
    exp = int(now + CHALLENGE_TTL_S)
    text = f"arx-auth-v1 host={_host()} account={name} perm={perm} action={_slug(action)} nonce={nonce} exp={exp}"
    return {"text": text, "nonce": nonce, "exp": exp, "account": name, "perm": perm}


def challenge_forms(text: str) -> tuple[bytes, ...]:
    """El desafío tal cual y con el salto de línea que añaden `echo` o Windows: la misma firma, sin trampa posible
    (el texto no acaba en espacios)."""
    raw = text.encode()
    return raw, raw + b"\n", raw + b"\r\n"


def check_signature(a: dict | None, text: str, signature) -> tuple[bool, str, str | None]:
    """(vale, motivo, id de la llave) de una firma SSHSIG del desafío `text` con alguna de las llaves de la cuenta."""
    why = "no key"
    for k in keys_of(a):
        ok, why, _info = sshsig.verify_any(signature, challenge_forms(text), k["blob"], need_uv=bool(k.get("pin")))
        if ok:
            return True, "", k.get("id")
        if why not in ("other key",):
            return False, why, k.get("id")
    return False, why, None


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
    lines = []
    if len(d) == 1:
        lines.append(tr("⚠ Only one person governs Arx here: if they lose their phone and their recovery words, nobody "
                        "can. Invite an admin:  sudo arx account invite <name> --role admin"))
    if (kw := key_warning()):   # 0.1.2 (01-H1)
        lines.append(kw)
    return "\n".join(lines) or None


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
        why = check_code(name, code, now, channel=channel)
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
    name = clean_name(name)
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
    name = clean_name(name)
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
    name = clean_name(name)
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
    name = clean_name(name)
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
        old, new = d["accounts"].get(tr_.get("from")), d["accounts"].get(to)
        # revisión 0.1.2 (01-L4): entre la oferta y la aceptación pasan hasta 24 h. Se vuelve a mirar que quien
        # entrega sigue siendo el superadmin y que quien recibe sigue siendo un admin activo: si no, la oferta muere
        if not old or old.get("role") != "superadmin" or not new or new.get("role") != "admin" \
                or new.get("status") != "active":
            d.pop("transfer", None)
            _save(d)
            return False, tr("the handover no longer stands: {o} is not the superadmin any more, or {t} is not an "
                             "active admin", o=tr_.get("from"), t=to)
        new["role"] = "superadmin"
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
        if not c.get("since") or now - float(c["since"]) < EMERGENCY_WAIT_S:
            return None
        new = c.get("first")
        # revisión 0.1.2 (01-L4): en 72 h cambian cosas. Quien recibe el puesto y quienes lo pidieron tienen que
        # seguir siendo admins ACTIVOS al vencer el plazo (antes: solo el rol de quien lo recibía, no su estado)
        def still(n) -> bool:
            a = d["accounts"].get(n) or {}
            return a.get("role") == "admin" and a.get("status") == "active"
        if not still(new) or sum(1 for n in set(c.get("by") or []) if still(n)) < EMERGENCY_ADMINS:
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
                 totp_counter=-1, throttle={}, seed_fails=0, recovered_at=_iso(_now()))
        had_keys = len(keys_of(a))
        # 0.1.2 (01-H1): quien recupera con la semilla puede haber perdido también su llave: se quitan todas y da de
        # alta la nueva (la semilla no está en el servidor: root solo no puede usar este camino para quitarlas)
        for k in ("fails", "locked_until", "keys", "nonces"):   # y los campos del bloqueo único de antes de la 0.1.2
            a.pop(k, None)
        _set_secret(name, secret)
        _save(d)
    _record("account_recovered", "high", tr("account {name} recovered with its seed: new key, new code, new seed",
                                            name=name), account=name)
    _notify(tr("🔑 Arx: the account {name} was recovered with its seed (new key, new authenticator code, new seed). "
               "If it was not you, act now.", name=name)
            + (" " + tr("Its {n} enrolled key(s) were removed: enroll again with  sudo arx account key add", n=had_keys)
               if had_keys else ""))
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


def authenticate(name: str, pw: str, code: str | None, now: float | None = None, channel: str = LOCAL,
                 sig=None, challenge: dict | None = None, perm: str | None = None) -> str | None:
    """None si la cuenta, su clave y su segundo factor valen; si no, por qué. El segundo factor es siempre obligatorio:
    no existe (ni debe existir) un camino sin autenticador (0.1.1: fuera el parámetro `need_code`, que nadie usaba).
      · el código TOTP de la cuenta (lo gasta), o
      · `sig`: la firma de una de sus llaves sobre `challenge` (revisión 0.1.2, 01-H1). Para lo crítico (`perm` en
        CRITICAL), una cuenta con llaves SOLO entra con la firma: su TOTP no vale ahí.

    Revisión 0.1.2 (01-L1): un fallo de clave cuenta para la espera igual que uno de código (antes no contaba: se podía
    probar claves sin freno), y el mensaje es el mismo falle lo que falle (antes decía cuál de los dos)."""
    now = _now() if now is None else now
    wrong = tr("wrong security key or code")
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") == "disabled":
            return tr("unknown or disabled account")
        e = _entry(a, channel)
        block = throttle.blocked(e, now, hard=channel != LOCAL)
        if block:   # antes de calcular nada: una cuenta en espera no gasta CPU en scrypt
            return _blocked_text(name, channel, block)
        stored = a.get("pw")
        with_key = sig is not None or needs_key(a, perm)
    if not verify_pw(pw, stored):   # fuera del cerrojo: scrypt tarda
        _auth_failed(name, channel, now)
        return wrong
    if with_key:
        if not _signature_ok(name, sig, challenge, perm, now, channel):
            _auth_failed(name, channel, now, count=False)
            return wrong
    elif check_code(name, code or "", now, channel=channel):
        return wrong
    _rehash_if_weak(name, pw, stored)
    return None


def _auth_failed(name: str, channel: str, now: float, count: bool = True) -> None:
    notes: list[tuple] = []
    if count:
        with config.locked("accounts"):
            d = load()
            a = d["accounts"].get(name)
            if a:
                notes = _note_failure(name, channel, _entry(a, channel), now)
                _save(d)
    _record("account_auth_failed", "high", tr("account {name}: failed authentication through {channel}", name=name,
                                              channel=channel), account=name, channel=channel)
    _tell(name, channel, notes)


NONCES_KEPT = 8


def _signature_ok(name: str, sig, challenge: dict | None, perm: str | None, now: float, channel: str) -> bool:
    """¿La firma es de una llave de la cuenta, sobre ESE desafío, a tiempo y sin repetir? Apunta el fallo si no."""
    notes: list[tuple] = []
    ok = False
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return False
        ch = challenge if isinstance(challenge, dict) else {}
        used = [u for u in a.get("nonces") or [] if isinstance(u, list) and len(u) == 2 and float(u[1]) >= now]
        fresh = (sig is not None and ch.get("account") == name and ch.get("perm") == perm
                 and isinstance(ch.get("text"), str) and f" nonce={ch.get('nonce')} " in ch["text"]
                 and f" account={name} " in ch["text"] and now <= float(ch.get("exp") or 0)
                 and ch.get("nonce") not in [u[0] for u in used])
        if fresh:
            ok, _why, _kid = check_signature(a, ch["text"], sig)
        if ok:
            a["nonces"] = (used + [[ch["nonce"], float(ch["exp"])]])[-NONCES_KEPT:]   # un desafío vale una vez
            throttle.ok(_entry(a, channel))
            if a.get("status") == "pending":
                a["status"] = "active"
        else:
            notes = _note_failure(name, channel, _entry(a, channel), now)
        _save(d)
    _tell(name, channel, notes)
    return ok


def _rehash_if_weak(name: str, pw: str, stored: dict | None) -> bool:
    """La migración transparente del coste de scrypt (revisión 0.1.2, 01-H1): la clave acaba de comprobarse y está aquí
    en claro por última vez; si se guardó con menos coste, se guarda otra vez con el de ahora. True si cambió."""
    if not weak_hash(stored):
        return False
    new = hash_pw(pw)
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("pw") != stored:     # cambió entre medias (otro proceso): no se pisa
            return False
        a["pw"] = new
        _save(d)
    _record("account_rehashed", "info", tr("account {name}: security key stored again with the current scrypt cost",
                                           name=name), account=name)
    return True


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
    problem = second_factor(name, a, pw, perm, action, ask)[0]
    if problem:
        print("⛔ " + problem)
        return None
    _record("account_authorized", "info", tr("{name} authorized: {action}", name=name, action=action), account=name,
            perm=perm, factor="key" if needs_key(a, perm) else "totp")
    return name


def read_signature(ask=None) -> str:
    """La firma pegada en la terminal: de -----BEGIN SSH SIGNATURE----- a -----END…, o el base64 en una línea."""
    ask = ask or _input
    lines: list[str] = []
    for _ in range(60):
        line = str(ask("") or "").strip()
        if not line:
            if lines:
                break
            continue
        lines.append(line)
        if sshsig.END in line or (len(lines) == 1 and sshsig.BEGIN not in line):
            break
    return "\n".join(lines)


def sign_flow(a: dict, text: str, ask=None) -> str:
    """Consigue la firma del desafío: del agente SSH de quien está conectado, si ofrece una llave de la cuenta (con una
    FIDO2 basta tocarla), o pegada tras firmarla en su equipo con `ssh-keygen -Y sign`."""
    import os
    sock = os.environ.get("SSH_AUTH_SOCK")
    if sock:
        mine = set()
        for k in keys_of(a):
            try:
                mine.add(base64.b64decode(k["blob"]))
            except ValueError:
                continue
        for blob in sshsig.agent_keys(sock):
            if blob in mine:
                print(tr("Asking your SSH agent to sign (if your security key blinks, touch it)…"), flush=True)
                sig = sshsig.agent_sign(sock, blob, text.encode())
                if sig:
                    return sig
    print(tr("Sign this challenge with your Arx key, on the computer that holds it (never copy the key here):"))
    print(f"\n  printf %s '{text}' | ssh-keygen -Y sign -n {sshsig.NAMESPACE} -f ~/.ssh/id_ed25519\n")
    print(tr("Paste the signature (from -----BEGIN SSH SIGNATURE----- to -----END SSH SIGNATURE-----):"))
    return read_signature(ask)


def second_factor(name: str, a: dict, pw: str, perm: str, action: str, ask=None,
                  channel: str = LOCAL) -> tuple[str | None, dict]:
    """Pide el segundo factor que toca (la firma de una llave para lo crítico de una cuenta que tiene alguna; si no, el
    código) y lo comprueba con la clave. Devuelve (por qué no, o None; lo escrito, para pasárselo al gate)."""
    ask = ask or _input
    if needs_key(a, perm):
        ch = challenge(name, perm, action)
        sig = sign_flow(a, ch["text"], ask)
        return authenticate(name, pw, None, channel=channel, sig=sig, challenge=ch, perm=perm), \
            {"account": name, "key": pw, "sig": sig, "challenge": ch}
    code = ask(tr("Authenticator code: ")).strip()
    return authenticate(name, pw, code, channel=channel, perm=perm), {"account": name, "key": pw, "code": code}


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
    `fails`: los fallos que recuerda el gate, por cuenta, con el mismo retroceso que la terminal (revisión 0.1.2,
    01-M1; antes, 5 fallos y 15 min fijos). None si vale."""
    now = _now() if now is None else now
    fails = {} if fails is None else fails
    e = fails.get(name) if isinstance(fails.get(name), dict) else {}
    if throttle.blocked(e, now, hard=False):
        return "locked"
    a = (snap.get("accounts") or {}).get(name)
    if not a or a.get("status") == "disabled" or perm not in perms_of(a) or revoked(snap, disk, name, perm):
        return "account"

    def fail(why: str) -> str:
        throttle.fail(e, now)
        fails[name] = e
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
    problem, typed = second_factor(name, a, key, perm, action, ask)
    if problem:
        print("⛔ " + problem)
        return None
    _record("account_authorized", "info", tr("{name} authorized: {action}", name=name, action=action), account=name,
            perm=perm, factor="key" if needs_key(a, perm) else "totp")
    return (name, key, typed.get("code"))
