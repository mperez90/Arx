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

Alcance: estas cuentas gobiernan lo que se hace CON Arx; con la autoprotección, root no puede pararlo sin una cuenta,
y para lo crítico de una cuenta con llave hace falta además su firma.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import time
import unicodedata

from arx import config, obstime, sshsig, throttle, totp
from arx.i18n import N_, lang, tr

NAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
RESERVED = frozenset({"root", "arx", "system", "admin", "superadmin", "daemon", "nobody", "arx-admin", "everyone"})
ROLES = ("superadmin", "admin", "subadmin", "operator")
PERMS = ("read", "operate", "decide", "maintain", "configure", "window")
# 0.1.3 (operador de sistemas, decisión 7): quien hace el trabajo diario del servidor sin poder sobre Arx. Sus permisos
# son estos y nunca otros: leer y abrir SU ventana de cambios (window)
OPERATOR_PERMS = frozenset({"read", "window"})
PW_MIN, PW_MAX = 12, 128
DISPLAY_MAX = 64
TOTP_FAILS_MAX = 5   # intentos de un código de alta antes de anular la invitación
LOCAL = "local"      # el canal de la terminal del servidor (root): su propio contador, sin tope duro
UNKNOWN = "unknown"  # todo canal que el gate no reconoce: un solo contador para todos, con el tope de los remotos
FAILS_MAX = 64       # canales con contador propio por cuenta; los que pasen de ahí, al de los no reconocidos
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
CRITICAL = ("maintain", "configure", "accounts", "window")
# claves que nadie debería usar (corta: lo importante es la longitud mínima y no contener el nombre)
COMMON = frozenset({"password1234", "contraseña123", "123456789012", "qwertyuiop12", "administrator",
                    "adminadmin123", "changeme1234", "letmein12345", "iloveyou1234", "passw0rd1234",
                    "welcome12345", "bienvenido123", "abcdefghijkl", "aaaaaaaaaaaa", "111111111111"})


# ── almacenamiento ───────────────────────────────────────────────────────────
def _path():
    return config.config_dir() / "accounts.json"


def load() -> dict:
    d, raw, same = read_with_base(_path())
    d = d if isinstance(d, dict) else {}
    d.setdefault("accounts", {})
    note_base("accounts", d, raw, same)
    return d


def _save(d: dict, vouch: bool = True) -> None:
    if vouch:
        vouch_base("accounts", d)
    for a in (d.get("accounts") or {}).values():
        if isinstance(a, dict) and ("fails" in a or "locked_until" in a):   # el bloqueo único de la 0.1.1.1
            _settle(a, obstime.reading())
    config.write_json(_path(), d)


# ── la base de lo que una orden escribe (revisión C1) ─────────────────────────
# Cada orden de cuentas (y de `arx remote`) lee el fichero, cambia lo suyo y lo escribe entero; el gate adopta la entrada
# entera de la cuenta declarada. Lo que alguien pusiera a mano antes de que la orden leyera viajaría con su cambio.
# Antes de escribir, el gate avala que lo que la orden leyó es lo que él reconoce; si no, no se escribe.
class BaseRefused(Exception):
    """La orden iba a escribir sobre un fichero que el gate no reconoce (o el gate no contestó): no se escribió nada."""


BASE_KEEP = 16
_BASE: dict = {}    # (fichero, id del diccionario que devolvió la lectura) → (huella de esos bytes, copia de lo leído)


def read_with_base(path, default=None):
    """(config.read_json, los bytes leídos, ¿son los mismos de los que salió?)."""
    try:
        raw, size = config._read_bounded(path)
    except OSError:
        raw, size = None, None
    d = config.read_json(path, {} if default is None else default)
    try:
        same = raw is None or config._parse_for(path, raw, size) == d   # con el mismo cargador que read_json
    except (ValueError, RecursionError):
        same = False
    return d, raw, same


def note_base(key: str, d: dict, raw, same: bool) -> None:
    """Revisión de cuentasfix2: la base va atada a ESA lectura (el diccionario que la orden cambiará), no al fichero."""
    import copy
    sha = (hashlib.sha256(raw).hexdigest() if raw is not None else None) if same else "unknown"
    _BASE.pop((key, id(d)), None)
    _BASE[(key, id(d))] = (sha, copy.deepcopy(d))
    while len(_BASE) > BASE_KEEP:
        _BASE.pop(next(iter(_BASE)))


def _base_path(key: str):
    return _path() if key == "accounts" else config.config_dir() / "remote.json"


def base_view(key: str, d) -> dict:
    """Lo que el gate compara de accounts.json o remote.json (X1): de cada cuenta, sus campos de la foto, y lo que decide
    del documento; de cada equipo, sus REMOTE_FIELDS. Es lo que viaja con el aval y el anuncio, nunca el fichero."""
    d = d if isinstance(d, dict) else {}
    if key == "accounts":
        box = d.get("accounts") if isinstance(d.get("accounts"), dict) else {}
        return {"accounts": {n: _photo_of(a) for n, a in box.items() if isinstance(a, dict)},
                **{k: d[k] for k in DOC_FIELDS if d.get(k)}}
    from arx.modules import selfprotect
    return selfprotect._project("remote", d) or {"devices": {}}


DIFFER_MAX = 12


def _differ(key: str, read: dict, now: bytes | None) -> list[str]:
    """Qué cuentas o equipos (y qué de lo que decide el documento) difieren entre lo que la orden leyó y lo que hay
    ahora: como mucho DIFFER_MAX nombres, de 60 caracteres como mucho cada uno."""
    try:
        cur = config._parse(now) if now is not None else {}
    except ValueError:
        return []
    a, b = base_view(key, read), base_view(key, cur)
    box = "accounts" if key == "accounts" else "devices"
    out = sorted(str(n)[:60] for n in set(a[box]) | set(b[box]) if a[box].get(n) != b[box].get(n))
    out += [k for k in DOC_FIELDS if key == "accounts" and a.get(k) != b.get(k)]
    return out[:DIFFER_MAX]


def _gate_refusal(r: dict | None) -> str:
    """Por qué el gate no avaló, en palabras de la orden."""
    why = (r or {}).get("why")
    if why == "grant":
        return tr("Arx's gate no longer recognizes this command's pass (it expired): nothing was written. Run it again")
    if why == "busy":
        return tr("Arx's gate is busy with another command: nothing was written. Try again in a moment")
    if why == "big":
        return tr("what Arx's gate has to check is larger than it accepts at once: nothing was written")
    if why in ("body", "head"):
        return tr("Arx's gate did not accept the request as it came: nothing was written. Try again")
    return tr("Arx's gate did not answer, and these files only change with it: nothing was written. Try again in a "
              "moment (is arx-gate running?)")


def vouch_base(key: str, d: dict) -> None:
    """Antes de escribir `key` (accounts, remote): ¿el gate reconoce lo que esta orden leyó? Solo con un pase: lo que se
    escribe sin pase el gate no lo adopta (lo que endurece lo toma por su cuenta). Sin gate que mande, o el guardián,
    como siempre.

    V4: la orden manda por el socket lo que leyó (la copia de esa lectura) y el gate lo compara con lo que reconoce, sin
    volver a leer el fichero. Si los bytes del disco ya no son los que leyó, se le dice al gate (que
    lo anota): ningún proceso de Arx escribe ese fichero sin el cerrojo que esta orden tiene.
      · el gate lo reconoce: se escribe;
      · tiene cambios que el gate no reconoce: BaseRefused (y el gate lo avisa);
      · el gate no contesta: BaseRefused. Estos ficheros solo cambian con él."""
    if config.in_service() or not _GATE.get("grant") or not (_GATE["seen"] or gate_rules()):
        return
    sha, pristine = _BASE.get((key, id(d)), ("unknown", None))
    if pristine is None:
        raise BaseRefused(tr("this command no longer knows what it read from the file: nothing was written. Try again"))
    try:
        now = _base_path(key).read_bytes()
        changed = sha != hashlib.sha256(now).hexdigest()
    except OSError:
        now, changed = None, sha is not None
    req = {"op": "base", "file": key, "grant": _GATE["grant"], "content": base_view(key, pristine), "changed": changed}
    if changed:
        req["differ"] = _differ(key, pristine, now)
    r = _ask_gate(req, timeout=5.0)
    if r is None or "same" not in r:
        raise BaseRefused(_gate_refusal(r))
    if not r["same"]:
        what = ", ".join(str(x) for x in (r.get("what") or [])[:6]) or key
        raise BaseRefused(tr("the file holds changes Arx's gate does not recognize ({what}): nothing was written. "
                             "If they are yours:  sudo arx protect adopt  · if not:  sudo arx protect revert",
                             what=what))


def exist() -> bool:
    """¿Se gobierna con cuentas? Sin ninguna todavía, la palabra de siempre sigue valiendo (migración). Desde el primer
    superadmin queda la marca `accounts_since` en la configuración: si accounts.json desaparece o se daña, esto sigue
    siendo verdad y no se autoriza nada (revisión rc14, pista D, B3: la palabra volvía a valer en silencio)."""
    return bool(load()["accounts"]) or bool((config.load_config() or {}).get("accounts_since"))


def _no_account(name: str, active: bool = False) -> str:
    """«No existe esa cuenta», o, si el fichero de cuentas no está o no se lee (dañado, o no escrito como lo lee Arx),
    cómo volver a tenerlo desde lo que tiene el gate."""
    if lost():
        return tr("the accounts file is missing or cannot be read (/etc/arx/accounts.json): rebuild it from what "
                  "self-protection holds:  sudo arx protect revert")
    return tr("no active account {name}", name=name) if active else tr("no account {name}", name=name)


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


# El coste de scrypt de antes de 0.1.2: lo único que un Arx anterior sabe comprobar (pide 64 MiB como mucho). Solo para
# la clave de quien firma una bajada a esa versión (verificación de c0dbcc0, lab de bajada real a 0.1.1.1).
LEGACY_SCRYPT_N = 2 ** 15


def hash_pw(pw: str, n: int | None = None) -> dict:
    n = SCRYPT_N if n is None else n          # el de ahora (las pruebas lo cambian), no el de cuando se cargó el módulo
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=n, r=8, p=1, dklen=32, maxmem=_maxmem(n, 8, 1))
    return {"algo": "scrypt", "n": n, "r": 8, "p": 1, "salt": salt.hex(), "hash": h.hex()}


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


# alta12: la semilla de recuperación se guarda con N=2^15, no con el SCRYPT_N de las claves. Son 128 bits de azar (12
# palabras BIP-39): nadie los adivina a ningún coste de scrypt, así que bajarlo no debilita nada; y así las versiones
# anteriores a la 0.1.2, que no leen más de 2^15 (64 MiB), aceptan esas 12 palabras tras bajar de versión. Solo para lo
# que sale de new_seed: nunca para algo que elige una persona (una clave), que sigue con SCRYPT_N.
SEED_SCRYPT_N = 2 ** 15


def _seed_hash(ent: bytes) -> dict:
    if not isinstance(ent, bytes) or len(ent) != 16:
        raise ValueError("a recovery seed is 16 bytes of entropy")
    from arx import setexit
    # 0.1.3: junto al hash, la llave pública que sale de las mismas palabras (con otra sal y otra etiqueta): para ella
    # guarda el gate la salida de su conjunto del núcleo (modules/setrecover)
    return {**hash_pw(ent.hex(), n=SEED_SCRYPT_N), **setexit.words_public(ent)}


# ── TOTP por cuenta ──────────────────────────────────────────────────────────
# Lo que pasa si no se puede escribir (revisión 0.1.2, aviso del integrador: con el disco lleno, el contador de códigos
# usados y los fallos no llegaban al disco; el mismo código valía una y otra vez y veinte fallos no bloqueaban nada).
# Regla: lo que impide repetir o adivinar falla CERRADO. Un código cuyo uso no se puede apuntar se rechaza, y cada
# proceso recuerda además en memoria los contadores usados y los fallos (el guardián, con el bot y el relevo de la
# consola, vive mucho: ahí el retroceso funciona aunque el disco no acepte nada). Con el gate mandando no hay disco en
# medio: sus contadores ya viven en su memoria.
_MEM: dict = {"counters": {}, "fails": {}, "nonces": {}}
MEM_MAX = 1024


class Unsaved(Exception):
    """No se pudo apuntar en disco algo que impide repetir o adivinar: lo que dependía de ello no se hace."""


def _clocks(now: float | None, seen=None) -> tuple[float, tuple | float]:
    """Los dos relojes de una comprobación: la hora de pared (códigos TOTP, desafíos e invitaciones, que llevan hora) y el
    tiempo observado (las esperas y la ventana de fallos: arx.throttle), que un cambio de hora no mueve. Con `now` dado y
    sin `seen`, ese número vale para los dos."""
    if seen is None:
        seen = obstime.reading() if now is None else now
    return (_now() if now is None else now), seen


def _persist(d: dict) -> bool:
    """Guarda accounts.json. False (y un aviso en el registro, si se puede) si el disco no lo acepta."""
    try:
        _save(d)
        return True
    except OSError as e:
        _record("accounts_unsaved", "crit", tr("the Arx accounts file could not be written ({e}): codes and failures are "
                                               "kept in memory and what depends on them is refused",
                                               e=type(e).__name__))
        return False


def _ident(name: str) -> str:
    """La cuenta tal como la recuerda la memoria: su nombre Y su secreto. Una cuenta recuperada (secreto nuevo) o
    recreada con el mismo nombre empieza de cero, como en disco."""
    return name + "|" + hashlib.sha256(_secret_of(name).encode()).hexdigest()[:16]


# 0.1.2 · lim-confianza (L3-6): sin gate y con el disco lleno, la CLI (un proceso corto) no podía apuntar el uso de un
# código y lo rechazaba: el administrador se quedaba sin poder autenticar justo cuando hace falta liberar sitio. El uso
# se apunta además en /run/arx (tmpfs: no depende del disco lleno; root solo, 0600), que comparten todos los procesos
# hasta el reinicio; entonces los códigos de este rato ya caducaron (una ventana TOTP son 30 s). Lo que impide repetir
# un código sigue fallando cerrado si tampoco se puede apuntar allí.
RUN_USED_MAX = 256


def _run_used_path() -> str | None:
    d = config.run_dir()
    return str(d / "auth-used.json") if d else None


def _run_used(name: str) -> int:
    path = _run_used_path()
    if not path:
        return -1
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            d = json.load(f)
        return int((d if isinstance(d, dict) else {}).get(_ident(name), -1))
    except (OSError, ValueError, TypeError):
        return -1


def _run_spend(name: str, counter: int) -> bool:
    """Apunta en /run/arx que ese contador de esa cuenta ya se usó. True si quedó apuntado."""
    path = _run_used_path()
    if not path:
        return False
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        try:
            with open(path, encoding="utf-8", newline="\n") as f:
                d = json.load(f)
            d = d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            d = {}
        key = _ident(name)
        d[key] = max(int(d.get(key, -1)), int(counter))
        while len(d) > RUN_USED_MAX:
            d.pop(next(iter(d)))
        config.write_file(path, json.dumps(d))
        return True
    except (OSError, ValueError, TypeError):
        return False


def _boot_counter(now: float | None = None) -> int:
    """El paso de TOTP en que arrancó el sistema (btime de /proc/stat), o -1 si no se sabe (o si `now` es anterior al
    arranque: un reloj que no es este, como el de las pruebas)."""
    try:
        with open("/proc/stat", encoding="ascii", newline="\n") as f:
            btime = next(int(line.split()[1]) for line in f if line.startswith("btime "))
    except (OSError, StopIteration, ValueError, IndexError):
        return -1
    if now is not None and now < btime:
        return -1
    return btime // totp.STEP_S


def _mem_used(name: str) -> int:
    return max(int(_MEM["counters"].get(_ident(name), -1)), _run_used(name))


def _mem_spend(name: str, counter: int) -> None:
    box = _MEM["counters"]
    key = _ident(name)
    if key not in box and len(box) >= MEM_MAX:
        box.pop(next(iter(box)))
    box[key] = max(int(box.get(key, -1)), int(counter))


def _mem_fail(name: str, channel: str, seen, saved: bool, a: dict) -> None:
    """Un fallo que el disco no aceptó se recuerda aquí; si el disco lo aceptó, manda el disco (y lo de aquí sobra:
    así `arx account reopen` reabre de verdad también en el proceso del guardián)."""
    box, key = _MEM["fails"], (_ident(name), channel)
    if saved:
        box.pop(key, None)
        return
    if key not in box and len(box) >= MEM_MAX:
        box.pop(next(iter(box)))
    e = box.setdefault(key, {})
    # los intentos libres de la cuenta, con los que ya están apuntados en el disco
    others = {**{c: x for c, x in (a.get("throttle") or {}).items() if c != channel},
              **{f"mem|{c}": x for (who, c), x in box.items()
                 if who == key[0] and not _keeps_its_own(c)}}
    throttle.fail(e, seen, _free_spent(others, channel, e, seen))


def _mem_blocked(name: str, channel: str, seen) -> tuple[str, int] | None:
    e = _MEM["fails"].get((_ident(name), channel))
    if e:
        throttle.rebase(e, seen)
    return throttle.blocked(e, seen, hard=channel != LOCAL)


def _mem_ok(name: str, channel: str) -> None:
    _MEM["fails"].pop((_ident(name), channel), None)


def UNSAVED_TEXT() -> str:  # noqa: N802
    return tr("the use of this code could not be recorded (is the disk full?): nothing was done")


def USED_TEXT() -> str:  # noqa: N802
    return tr("that code was already used: wait for the next one (every 30 s) and try again")


def _wait_text(t: int) -> str:
    return tr("{n} s", n=t) if t < 90 else tr("{n} min", n=(t + 59) // 60)


def _blocked_text(name: str, channel: str, block: tuple[str, int]) -> str:
    kind, left = block
    if kind == "closed":
        return tr("{channel} is closed for {name} until {date} UTC ({n} failed attempts in {d} days). Reopen it on "
                  "the server:  sudo arx account reopen {name} {channel}", channel=channel, name=name,
                  date=time.strftime("%Y-%m-%d %H:%M", time.gmtime(_now() + left)), n=throttle.WINDOW_MAX,
                  d=throttle.WINDOW_DAYS)
    return tr("too many failed attempts for {name}: wait {t} and try again (each way in has its own count: arx remote "
              "from a known device is not waiting)", name=name, t=_wait_text(left))


def _old_fails(a: dict, seen) -> dict | None:
    """Los fallos de una cuenta de la 0.1.1.1 (uno para todos los canales: `fails` seguidos y `locked_until`), como una
    entrada de ahora, o None si no lleva. `locked_until` es una hora de pared: lo que falte para ella, y como mucho CAP_S,
    es lo que se espera en el tiempo de `seen`; la que ya pasó (la 0.1.1.1 la dejaba escrita) no espera."""
    n, until = a.get("fails"), a.get("locked_until")
    n = min(n, throttle.WINDOW_MAX) if isinstance(n, int) and not isinstance(n, bool) and n > 0 else 0
    left = until - _now() if isinstance(until, (int, float)) else 0
    return throttle.fresh(seen, streak=n, wait=left) if n or left > 0 else None


def _settle(a: dict, seen) -> bool:
    """Los contadores de una cuenta, en el tiempo de ahora: lo que llevara de la 0.1.1.1 pasa a la terminal (la vía por la
    que se entra al servidor) y sale del fichero; lo de otra época, throttle.rebase. True si cambió algo: hay que
    guardarlo."""
    old = _old_fails(a, seen)
    changed = any([a.pop(k, None) is not None for k in ("fails", "locked_until")])
    if old:
        throttle.join(_entry(a, LOCAL), old, seen)
    box = a.get("throttle")
    for e in box.values() if isinstance(box, dict) else ():
        if isinstance(e, dict) and throttle.rebase(e, seen):
            changed = True
    return changed


def fails_in_file(a, seen) -> dict:
    """Los contadores que una cuenta lleva en accounts.json (los de la 0.1.1.1 y los de un servidor sin gate), por canal y en
    el tiempo de `seen`: para el gate que se hace cargo de ella sin estado suyo de antes."""
    if not isinstance(a, dict):
        return {}
    mine = json.loads(json.dumps({k: a.get(k) for k in ("throttle", "fails", "locked_until")}, default=str))
    _settle(mine, seen)
    return {c: e for c, e in (mine.get("throttle") or {}).items()
            if isinstance(e, dict) and (e.get("streak") or e.get("until") or e.get("days"))}


def _entry(a: dict, channel: str) -> dict:
    """El estado de fallos de esa cuenta por ese canal (revisión 0.1.2, 01-M1: uno por canal, nunca compartido)."""
    box = a.get("throttle")
    if not isinstance(box, dict):
        box = a["throttle"] = {}
    e = box.get(channel)
    if not isinstance(e, dict):
        e = box[channel] = {}
    return e


def _keeps_its_own(channel) -> bool:
    """¿Un canal del guardián, con sus propios intentos libres? También si lleva detrás a quién («telegram:7»)."""
    return str(channel).split(":", 1)[0] in CHANNELS


def _free_spent(box: dict, channel: str, mine: dict, seen) -> int:
    """Los intentos libres de una cuenta (`box`: sus contadores) que ya se gastaron por otro camino. Los comparten la
    terminal, los equipos de `arx remote` y los canales que no se reconocen: una misma orden del servidor puede pasar por
    los tres. Telegram y la consola, que atiende el guardián, llevan los suyos aparte."""
    if _keeps_its_own(channel):
        return 0
    return throttle.free_spent([e for c, e in box.items() if e is not mine and not _keeps_its_own(c)], seen)


def _note_failure(name: str, channel: str, a: dict, seen) -> list[tuple]:
    """Apunta un fallo. Devuelve lo que hay que registrar y avisar (fuera del cerrojo)."""
    _settle(a, seen)
    e = _entry(a, channel)
    waited = bool(e.get("until"))
    wait = throttle.fail(e, seen, _free_spent(a["throttle"], channel, e, seen))
    out = []
    if channel != LOCAL and throttle.recent(e, seen) == throttle.WINDOW_MAX:
        out.append(("account_channel_closed", "crit",
                    tr("account {name}: {n} failed attempts through {channel} in {d} days; that channel is closed for "
                       "it until someone reopens it on the server", name=name, n=throttle.WINDOW_MAX, channel=channel,
                       d=throttle.WINDOW_DAYS), True))
    elif wait and (not waited or e["streak"] == throttle.FREE + 6):   # la primera espera y la máxima
        out.append(("account_locked_out", "high",
                    tr("account {name}: {n} failed attempts in a row through {channel}; next try in {t}", name=name,
                       n=e.get("streak"), channel=channel, t=_wait_text(wait))
                    if e["streak"] > throttle.FREE else
                    tr("account {name}: a failed attempt through {channel}, and the attempts without a wait were already "
                       "used through its other ways in; next try in {t}", name=name, channel=channel,
                       t=_wait_text(wait)), False))
    return out


def _tell(name: str, channel: str, notes: list[tuple]) -> None:
    for kind, sev, detail, loud in notes:
        _record(kind, sev, detail, account=name, channel=channel)
        if loud:
            _notify("🚨 Arx: " + detail + ".")


def _channel_kind(channel: str) -> str:
    """«remote:0a1b2c3d» → «remote»: el estado es por equipo; los mensajes y `reopen` hablan del canal."""
    return str(channel).split(":", 1)[0]


def _activate_if_pending(name: str) -> None:
    """El gate acaba de dar por bueno el primer código de una cuenta «pendiente»: pasa a «activa» y se le anuncia. Si
    no se puede escribir, sigue «pendiente» (eso solo quita: una cuenta pendiente no actúa por un canal)."""
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") != "pending":
            return
        a["status"] = "active"
        if not _persist(d):
            return
        announce("accounts", [name])   # K5: con el cerrojo, antes de que otra orden lea


def check_code(name: str, code: str, now: float | None = None, channel: str = LOCAL,
               perm: str | None = None, seen=None, action: str = "") -> str | None:
    """None si el código de esa cuenta vale (y lo gasta); si no, por qué. Los fallos cuentan por (cuenta, canal): un
    canal en espera no afecta a los demás, y un código rechazado por la espera no se gasta. `seen`: _clocks."""
    now, seen = _clocks(now, seen)
    notes: list[tuple] = []
    state = gate_state()
    if state == "silent":
        return gate_silent_text()
    if state == "rules":   # 01-H2 y 01-L3: un solo verificador y un solo contador; el código vale una vez en total
        r = _gate_code(name, code, perm or "activate", channel, action)   # un código solo, en la terminal: activar
        if not r or not r.get("ok"):
            return tr("wrong or already used code") if r and r.get("why") == "denied" else _gate_why(name, channel, r)
        _activate_if_pending(name)
        return None
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return tr("unknown account")
        settled = _settle(a, seen)
        e = _entry(a, channel)
        block = throttle.blocked(e, seen, hard=channel != LOCAL) or _mem_blocked(name, channel, seen)
        if block:
            if settled:
                _persist(d)
            return _blocked_text(name, channel, block)
        if not _secret_of(name):
            # sin el secreto de su código aquí (lo tiene el gate, que no contesta como verificador): nada que comprobar
            # ni que contar como fallo; se dice qué falta y la orden que lo arregla
            return _gate_why(name, channel, {"ok": False, "why": "secret_absent"})
        counter = totp.counter_for(str(code or "").strip(), _secret_of(name), now)
        if counter is not None and counter <= max(int(a.get("totp_counter", -1)), _mem_used(name), _boot_counter(now)):
            # revisión O7: dos órdenes en la misma ventana de 30 s; no es un fallo. Revisión B1: tampoco vale un código
            # de antes del arranque (con el disco lleno su uso solo quedó en /run, que el reinicio borra)
            return USED_TEXT()
        failed = counter is None
        if failed:
            notes = _note_failure(name, channel, a, seen)
        else:
            a["totp_counter"] = counter
            _mem_spend(name, counter)                 # gastado en este proceso, se pueda apuntar en disco o no
            throttle.ok(e)
            _mem_ok(name, channel)
            if a.get("status") == "pending":
                a["status"] = "active"
        saved = _persist(d)
        if failed:
            _mem_fail(name, channel, seen, saved, a)
    if failed:
        _tell(name, channel, notes)
        return tr("wrong or already used code")
    if not saved and not _run_spend(name, counter):
        # el uso del código no quedó apuntado ni en el disco ni en /run (L3-6): otro proceso podría aceptarlo otra vez.
        # Falla cerrado
        return UNSAVED_TEXT()
    return None


def reopen(name: str, channel: str | None = None) -> tuple[bool, str]:
    """Reabre para esa cuenta un canal cerrado por fallos (o todos). Quien lo pide ya se autenticó en la terminal."""
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return False, _no_account(name)
        box = a.get("throttle") if isinstance(a.get("throttle"), dict) else {}
        gone = [c for c in box if channel is None or c == channel or _channel_kind(c) == channel]
        for c in gone:
            box.pop(c, None)
        _save(d)
    if _GATE["seen"]:   # con el gate mandando, los fallos están en su memoria
        _ask_gate({"op": "reopen", "grant": _GATE["grant"], "account": name, "channel": channel})
    what = channel or tr("every channel")
    _record("account_channel_reopened", "med", tr("account {name}: {channel} reopened after failed attempts", name=name,
                                                  channel=what), account=name, channel=channel)
    return True, tr("{channel} is open again for {name}", channel=what, name=name)


# ── llaves de cuenta: el factor cuyo secreto no está en el servidor (01-H1) ──
def keys_of(a: dict | None) -> list[dict]:
    return [k for k in (a or {}).get("keys") or [] if isinstance(k, dict) and isinstance(k.get("blob"), str)]


def _pw_print(stored) -> str:
    import json
    return "pw:" + hashlib.sha256(json.dumps(stored, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _key_print(blob: str) -> str:
    return "key:" + hashlib.sha256(str(blob).encode()).hexdigest()[:16]


def credential_prints(a: dict | None) -> list[str]:
    """Huellas de lo que prueba ser esa cuenta: su clave tal como está guardada (hash scrypt con su sal) y la mitad
    pública de cada llave. Verificación final N2: tras un reinicio del gate con otras cuentas, solo puede responder de
    él quien demuestre una de estas de ANTES del reinicio (una cuenta nueva o recreada tiene otra sal y otras llaves)."""
    out = [_pw_print(a["pw"])] if (a or {}).get("pw") else []
    return out + [_key_print(k["blob"]) for k in keys_of(a)]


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
            return False, _no_account(name, active=True)
        for other, oa in d["accounts"].items():
            if any(x.get("blob") == k["blob"] for x in keys_of(oa)):
                return False, tr("that key is already enrolled (account {name})", name=other)
        if len(keys_of(a)) >= KEYS_MAX:
            return False, tr("an account holds up to {n} keys: remove one first", n=KEYS_MAX)
        a["keys"] = keys_of(a) + [{"id": kid, "type": k["type"], "blob": k["blob"], "fp": k["fp"],
                                   "label": " ".join(str(label or k["comment"] or "").split())[:40],
                                   "pin": bool(pin), "added_at": _iso(_now())}]
        _save(d)
        announce("accounts", [name])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
            return False, _no_account(name)
        keep = [k for k in keys_of(a) if k.get("id") != kid]
        if len(keep) == len(keys_of(a)):
            return False, tr("the account {name} has no key {id}", name=name, id=kid)
        a["keys"] = keep
        _save(d)
        if (bad := _took([name])):
            return bad
    _record("account_key_removed", "high", tr("account {name}: key {id} removed ({n} left)", name=name, id=kid,
                                              n=len(keep)), account=name, key=kid)
    _notify(tr("🔑 Arx: a key of the account {name} was removed ({n} left).", name=name, n=len(keep))
            + ("" if keep else " " + tr("Its critical actions are back to the authenticator code, which does not "
                                        "resist root on the server.")))
    return True, tr("key {id} removed", id=kid)


FIRST_KEY_ACTION = "account-key-add"


def nokey_text(name: str) -> str:
    return tr("accounts.require_key is on: what is critical needs a key, and {name} has none. Enroll the first one "
              "(it accepts your 6-digit code for that):  sudo arx account key add", name=name)


def first_key_text(name: str) -> str:
    return tr("What is critical asks for the signature of a key (accounts.require_key, on for a new install). Once the "
              "authenticator is set up, enroll {name}'s first key with the 6-digit code:  sudo arx account key add",
              name=name)


def require_key(cfg: dict | None = None) -> bool:
    """accounts.require_key: lo crítico pide la firma de una llave a TODAS las cuentas (una sin llave no hace nada
    crítico). Puesto de fábrica en una instalación nueva (`init_superadmin`, decisión 17); en las de antes, a mano
    (endurece: no pide cuenta). El gate lo lee de la configuración que tiene por buena."""
    c = (cfg if cfg is not None else config.load_config()) or {}
    return ((c.get("accounts") or {}).get("require_key")) is True


def new_install(cfg: dict | None) -> bool:
    """Decisión 17 de 0.1.2: ¿un servidor que Arx nunca gobernó? Ni la palabra de autorización (una migración) ni la
    marca de cuentas (`accounts_since`: ya las tuvo). Lo que ya existía no cambia al actualizar."""
    c = cfg or {}
    return not c.get("auth_word") and not c.get("accounts_since")


# alta12: lo que deja una instalación que tuvo cuentas (o un Arx anterior), para no crear una «primera» cuenta libre
LOG_ACCOUNT_KINDS = ("account_created", "accounts_recreated", "account_enrolled", "account_recovered",
                     "account_authorized", "account_transfer_done", "accounts_reclaimed", "accounts_start_over")
ACCOUNT_TRACES = ("accounts", "accounts_since", "governs", "gate_photo", "retained_config", "sealed_log")


def governed_traces(cfg: dict | None = None, scope: str = "install") -> list[str]:
    """Las huellas de que este servidor ya se gobernó con cuentas de Arx, cada una por su nombre:
      · «accounts» y «accounts_since»: accounts.json, o la marca de la configuración;
      · «governs», «gate_photo», «retained_config»: en el estado del gate, su marca de que gobierna, su foto de las
        cuentas o la configuración que tenía por buena con cuentas;
      · «sealed_log»: el registro sellado con eventos de cuentas (también los ficheros apartados).
    Con `scope` «install» (lo que mira el alta), además lo que deja un Arx anterior aunque no se sepa si tuvo cuentas:
      · «tpm_counter»: el contador del TPM pasado de cero sin un estado de esta instalación que lo explique
        («tpm_unknown»: el TPM no contesta ahora; se vuelve a probar);
      · «pinned_sets»: conjuntos fijados en bpffs que no sujeta nadie vivo;
      · «previous_install»: el registro sellado dice que el gate encontró una instalación anterior.
    Con «state», las de cuentas sin leer el registro.
    Vacío: una instalación nueva de verdad."""
    c = cfg if cfg is not None else (config.load_config() or {})
    out = []
    from arx.modules import uninstall
    if os.path.exists(config.state_dir() / uninstall.UNFINISHED_MARK):
        out.append("uninstall_unfinished")
    if load()["accounts"]:
        out.append("accounts")
    if c.get("accounts_since"):
        out.append("accounts_since")
    d = config.read_json(config.state_dir() / GATE_STATE, {})
    d = d if isinstance(d, dict) else {}
    if d.get("governs"):
        out.append("governs")
    photo = d.get("accounts_photo") if isinstance(d.get("accounts_photo"), dict) else {}
    if photo.get("accounts"):
        out.append("gate_photo")
    held = (d.get("photos") or {}).get("config") if isinstance(d.get("photos"), dict) else None
    if isinstance(held, dict) and (held.get("accounts_since") or (held.get("accounts") or {}).get("require_key")):
        out.append("retained_config")
    if scope == "state":
        return out
    log_kinds = LOG_ACCOUNT_KINDS + (("self_tamper",) if scope == "install" else ())
    try:
        from arx.modules import logchain, response
        found = logchain.records(response._incidents_path(), log_kinds)
        if any(r.get("kind") in LOG_ACCOUNT_KINDS for r in found):
            out.append("sealed_log")
        if scope == "install" and any(str(r.get("fp_key") or "").startswith("self_tamper|previous|") for r in found):
            out.append("previous_install")
    except Exception as e:  # noqa: BLE001 - sin poder leerlo, no se da por limpio: se dice
        from arx.modules import vitals
        vitals.swallowed("accounts.governed_traces.log", e)
        out.append("sealed_log_unreadable")
    if scope != "install":
        return out
    out += _tpm_trace(d)
    try:
        from arx.modules import bpflsm, selfprotect
        if any(selfprotect._set_occupied(p) is False or selfprotect._set_orphan(p) in ("orphan", "unlisted")
               for p in bpflsm.secret_sets()):
            out.append("pinned_sets")
    except Exception as e:  # noqa: BLE001 - sin bpffs (otro sistema, sin root): nada que mirar ahí
        from arx.modules import vitals
        vitals.swallowed("accounts.governed_traces.bpffs", e)
    return out


def _tpm_trace(state: dict) -> list[str]:
    from arx import tpmseal
    try:
        if not tpmseal.available():
            return []
        seen = tpmseal._nv_seen()
        if seen is None:
            return ["tpm_unknown"]
        if seen <= 0:
            return []
        if isinstance(state.get("tpm"), dict):
            from arx.modules import selfprotect
            verdict, _body = tpmseal.state_open(selfprotect.GATE_SEAL, dict(state))
            if verdict == "ok":
                return []   # el contador es el de esta instalación: su estado sellado casa con él
            if verdict == "unavailable":
                return ["tpm_unknown"]
        return ["tpm_counter"]
    except Exception as e:  # noqa: BLE001 - lo que no se pudo mirar no se da por limpio
        from arx.modules import vitals
        vitals.swallowed("accounts._tpm_trace", e)
        return ["tpm_unknown"]


def ever_governed(cfg: dict | None = None) -> bool:
    """¿Queda alguna huella de que aquí hubo cuentas (o un Arx anterior)? Sin ninguna, la primera cuenta se crea libre."""
    return bool(governed_traces(cfg))


TRACE_TEXT = {
    "accounts": N_("the accounts file"), "accounts_since": N_("the accounts mark in the configuration"),
    "governs": N_("the gate's mark that it governs with accounts"), "gate_photo": N_("the gate's photo of the accounts"),
    "retained_config": N_("the configuration the gate held as good"), "sealed_log": N_("account events in the sealed log"),
    "sealed_log_unreadable": N_("a sealed log that cannot be read"), "tpm_counter": N_("the TPM counter of an earlier Arx"),
    "tpm_unknown": N_("the TPM, which does not answer now (try again in a minute)"),
    "pinned_sets": N_("sets pinned in bpffs by an earlier Arx"),
    "previous_install": N_("the sealed log says there was an earlier installation of Arx"),
    "uninstall_unfinished": N_("an uninstall of Arx that did not finish (sudo arx uninstall)"),
}


def traces_text(traces: list[str]) -> str:
    return ", ".join(tr(TRACE_TEXT[t]) if t in TRACE_TEXT else t for t in traces)


def no_free_first_text(traces: list[str]) -> str:
    """Por qué no se crea una «primera» cuenta libre, y qué hacer."""
    return tr("this server already had Arx accounts ({traces}): no first account is created anew. Recover the superadmin "
              "with its 12 words:  sudo arx setup  (it asks for them). If you are reinstalling and nobody has them:  "
              "sudo arx setup --start-over  (critical, told on every channel; what was before has no continuity)",
              traces=traces_text(traces))


def start_installed_gate(wait_s: float = 15.0) -> bool:
    """El gate instalado y parado se arranca antes de decidir nada (quien guarda la foto de las cuentas es él). True si
    contesta."""
    from arx import runcmd
    if _ask_gate({"op": "status"}, timeout=2.0) is not None:
        return True
    unit = "/etc/systemd/system/arx-gate.service"
    if not (os.path.exists(unit) and os.path.isdir("/run/systemd/system") and runcmd.tool("systemctl")
            and hasattr(os, "geteuid") and os.geteuid() == 0):
        return False
    runcmd.run(["systemctl", "start", "arx-gate"], check=False, timeout=60)
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        if _ask_gate({"op": "status"}, timeout=2.0) is not None:
            return True
        time.sleep(0.5)
    return False


def start_over_blocker() -> str | None:
    """`--start-over` no es más barato que las 12 palabras cuando alguien puede comprobarlas: con el gate gobernando
    (también el que estaba instalado y parado: se arranca primero), o con su foto de las cuentas en el disco y el gate
    sin contestar, no vale. None: se puede empezar de nuevo."""
    up = start_installed_gate()
    state = gate_state()
    if state == "rules":
        return tr("Arx's gate still governs this server with its accounts: --start-over does not replace them. Recover "
                  "the superadmin with its 12 words:  sudo arx setup")
    if state == "silent":
        return gate_silent_text()
    if not up and "gate_photo" in governed_traces(scope="accounts"):
        return tr("the gate's state still holds the photo of the accounts and the gate does not answer: start it "
                  "(sudo systemctl start arx-gate) and recover the superadmin with its 12 words:  sudo arx setup")
    return None


def reclaim(name: str, seed_text: str, new_pw: str, language: str | None = None):
    """alta12: el superadmin de un servidor cuyo accounts.json ya no las tiene, con sus 12 palabras. Las comprueba el
    gate con su foto; con ese pase, accounts.json se rehace desde la foto del gate y la cuenta se recupera (clave,
    código y semilla nuevos). Crítico y aviso por los canales. (hecho, motivo, secreto TOTP, semilla)"""
    name = clean_name(name)
    problem = password_problem(new_pw, name)
    if problem:
        return False, problem, None, None
    if not start_installed_gate() or gate_state() != "rules":
        return False, tr("nobody on this server can check the 12 words now (no gate with the photo of the accounts): "
                         "if you are reinstalling,  sudo arx setup --start-over"), None, None
    r = _ask_gate({"op": "authorize", "account": name, "perm": "self", "seed": str(seed_text or ""),
                   "action": "account reclaim"})
    if not r or not r.get("ok"):
        _record("account_recover_failed", "high", tr("account {name}: wrong recovery seed", name=name), account=name)
        return False, tr("the recovery words do not match"), None, None
    _GATE.update(grant=r.get("grant"), account=name)
    p = _ask_gate({"op": "photo", "grant": r.get("grant")}, timeout=10.0) or {}
    if not p.get("ok") or not p.get("accounts"):
        return False, tr("Arx's gate did not hand over its photo of the accounts ({why})", why=p.get("why") or "?"), \
            None, None
    from arx.modules import selfprotect
    plan = selfprotect._revert_plan(p)
    with config.locked("accounts"), unannounced():
        if load()["accounts"]:
            return False, tr("there are already accounts: the superadmin is {o}", o=owner() or "?"), None, None
        _save(plan["accounts"] or {"accounts": p["accounts"]}, vouch=False)   # lo que el gate ya tiene
    with config.locked():
        cfg = config.load_config_disk() or {}
        if not cfg.get("accounts_since"):
            cfg["accounts_since"] = _iso(_now())
            config.save_config(cfg)
    ok, why, secret, seed = recover(name, seed_text, new_pw, language)
    if not ok:
        return ok, why, secret, seed
    _record("accounts_reclaimed", "crit", tr("the accounts file was rebuilt from the gate's photo and {name} recovered "
                                              "its account with its 12 words", name=name), account=name)
    _notify(tr("🚨 Arx: the accounts file of this server was rebuilt from what the gate holds, and {name} recovered "
               "the superadmin with its 12 words. If it wasn't you, act now.", name=name))
    return True, "", secret, seed


def keyless() -> list[str]:
    """Las cuentas activas que pueden hacer algo crítico y no tienen llave: su segundo factor para eso es el TOTP,
    cuyo secreto está en el servidor."""
    return sorted(n for n, a in load()["accounts"].items()
                  if a.get("status") in ("active", "pending") and not keys_of(a)
                  and perms_of(a) & {"maintain", "configure"})


def key_warning() -> str | None:
    names = keyless()
    if require_key():
        spare = sorted(n for n, a in load()["accounts"].items() if a.get("status") == "active"
                       and perms_of(a) & {"maintain", "configure"} and len(keys_of(a)) == 1)
        if names:
            return tr("⚠ accounts.require_key is on and {names} have no key: they cannot do anything critical until "
                      "they enroll one (sudo arx account key add)", names=", ".join(names))
        if spare:
            return tr("⚠ accounts.require_key is on and {names} have a single key: if it is lost, only their 12 recovery "
                      "words get them back. Enroll a spare:  sudo arx account key add", names=", ".join(spare))
        return None
    if not names:
        return None
    return tr("⚠ Without a key: {names}. For what is critical their second factor is the 6-digit code; a key is "
              "stronger. Each of them:  sudo arx account key add  (an SSH key or, better, a FIDO2 hardware key)",
              names=", ".join(names))


REQUIRE_KEY_ON = "sudo arx config set accounts.require_key true"


def require_key_advice() -> str | None:
    """alta12 (5): un servidor con cuentas y sin accounts.require_key (las instalaciones de antes de la 0.1.2 no lo
    traen): lo que proponen arx doctor, arx status y el resumen tras actualizar, con la orden exacta. Nunca se pone solo:
    dejaría fuera de lo crítico a quien no tiene llave."""
    if not exist() or require_key():
        return None
    names = keyless()
    if names:
        return tr("accounts.require_key is off: what is critical is approved with the key and the 6-digit code. Add a "
                  "security key to {names}:  sudo arx account key add  — and then:  {cmd}", names=", ".join(names),
                  cmd=REQUIRE_KEY_ON)
    return tr("accounts.require_key is off and every account has a key: to make what is critical always ask for it:  "
              "{cmd}", cmd=REQUIRE_KEY_ON)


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
    if a.get("role") == "operator":   # fixed: whatever its record says, never more
        return set(OPERATOR_PERMS)
    return {p for p in a.get("perms") or [] if p in PERMS}


def can_manage(actor: dict, target: dict) -> bool:
    """¿Puede `actor` crear, borrar o cambiar a `target`? El superadmin, a cualquiera por debajo; un admin, a los
    subadmins y a los operadores (de cualquiera); un subadmin o un operador, a nadie."""
    if actor is target or actor.get("name") == target.get("name"):
        return False
    if actor.get("role") == "superadmin":
        return target.get("role") != "superadmin"
    if actor.get("role") == "admin":
        return target.get("role") in ("subadmin", "operator")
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
    if (cw := channel_warning(cfg)):   # 0.1.2 (01-M2)
        lines.append(cw)
    return "\n".join(lines) or None


# ── canales: Telegram y la consola hablan como UNA cuenta ────────────────────
CHANNELS = ("telegram", "console")
# T1: en un grupo de Telegram manda cada persona con SU cuenta: el canal «telegram:<su id de Telegram>», ligado como los
# otros a un subadmin activo (y en la foto del gate). El chat privado sigue siendo «telegram».
TG_PERSON = re.compile(r"telegram:[1-9][0-9]{0,19}")
TG_SERVICE_IDS = frozenset({"1087968824", "136817688", "777000"})   # el administrador anónimo, un canal, Telegram
# 0.1.3 (F5): on the console, each person with their own passkey and their own Arx account: «console:<name>»
CONSOLE_PERSON = re.compile(r"console:[a-z][a-z0-9_.-]{1,31}")


def is_channel(channel: str) -> bool:
    """¿Es un canal que se liga a una cuenta (Telegram, la consola, o una persona de Telegram)?"""
    return channel in CHANNELS or bool(TG_PERSON.fullmatch(str(channel))) or bool(CONSOLE_PERSON.fullmatch(str(channel)))


def person_channels(doc: dict, name: str) -> set[str]:
    """Los canales de persona de Telegram («telegram:<id>») ligados a esa cuenta en un documento de cuentas."""
    return {str(c) for c, n in ((doc or {}).get("channels") or {}).items() if n == name and TG_PERSON.fullmatch(str(c))}


def telegram_people() -> dict[str, str]:
    """T1: {id de Telegram: cuenta} de las personas ligadas a su propia cuenta (subadmin activo)."""
    out = {}
    for ch in ((load().get("channels") or {}) if exist() else {}):
        if TG_PERSON.fullmatch(str(ch)) and (name := channel_account(ch)):
            out[ch.partition(":")[2]] = name
    return out


def channel_account(channel: str) -> str | None:
    """La cuenta que actúa por ese canal: la ligada con `arx account channel`, si es un subadmin ACTIVO. Si no, nadie.

    Revisión 0.1.2 (01-M2): hasta la 0.1.1, un canal sin cuenta ligada actuaba como el superadmin; quien controlara el
    chat y viera un código suyo tenía los permisos máximos con un solo factor. Ahora un canal sin cuenta solo lee y
    endurece, y su cuenta es una dedicada, de subadmin, con los permisos justos: el código del superadmin no se teclea
    nunca en un chat. (01-L4: una cuenta «pendiente», sin su primer código verificado, tampoco actúa.)"""
    d = load()
    name = (d.get("channels") or {}).get(channel)
    a = d["accounts"].get(name) if name else None
    if a and a.get("status") == "active" and a.get("role") in ("subadmin", "operator"):
        return name   # an operator, to read and close its own window (its permissions are fixed)
    return None


def channel_hint(channel: str) -> str:
    return tr("{c} is not linked to an Arx account of its own, so it only reads and hardens. To decide from it, on the "
              "server: 1) sudo arx account invite {c}-ops --role subadmin --perms read,operate,decide  (add maintain for "
              "/pause and /mute); 2) sudo arx account enroll {c}-ops  (its own entry in an authenticator and its 12 "
              "words); 3) sudo arx account channel {c} {c}-ops", c=channel)


def bind_channel(channel: str, name: str) -> tuple[bool, str]:
    """Liga el canal a una cuenta activa. Quien lo pide ya pasó `authorize("configure", …)`. 0.1.2 (01-M2): solo a un
    subadmin (una cuenta dedicada al canal, con los permisos justos), nunca al superadmin ni a un admin."""
    if not is_channel(channel):
        return False, tr("unknown channel {c} (telegram or console)", c=channel)
    if TG_PERSON.fullmatch(channel) and channel.partition(":")[2] in TG_SERVICE_IDS:
        return False, tr("{p} is a Telegram service account (an anonymous administrator, a channel or Telegram "
                         "itself), not a person: it never gives orders to Arx", p=channel.partition(":")[2])
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") != "active":
            return False, _no_account(name, active=True)
        if a.get("role") not in ("subadmin", "operator"):
            return False, tr("a channel acts as a dedicated subadmin account with just the permissions it needs, never "
                             "as the superadmin or an admin (their codes are not typed into a chat). Create one:  sudo "
                             "arx account invite {c}-ops --role subadmin --perms read,operate,decide", c=channel)
        d.setdefault("channels", {})[channel] = name
        _save(d)
        announce("accounts", [])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
    _record("account_channel", "med", tr("{c} now acts as the account {name}", c=channel, name=name),
            account=name, channel=channel)
    return True, tr("{c} now acts as the account {name}: its codes and its permissions.", c=channel, name=name)


def unbind_channel(channel: str) -> tuple[bool, str]:
    """T1: deshace la ligadura de un canal (lo que quita no pide más que quien lo pide ya pasó «configure»)."""
    if not is_channel(channel):
        return False, tr("unknown channel {c} (telegram or console)", c=channel)
    with config.locked("accounts"):
        d = load()
        if channel not in (d.get("channels") or {}):
            return True, tr("{c} was not linked to any account", c=channel)
        name = d["channels"].pop(channel)
        _save(d)
        announce("accounts", [])
    _record("account_channel", "med", tr("{c} no longer acts as the account {name}", c=channel, name=name),
            account=name, channel=channel)
    return True, tr("{c} no longer acts as the account {name}.", c=channel, name=name)


def channel_check(channel: str, perm: str, code: str | None = None, now: float | None = None,
                  action: str = "") -> tuple[str | None, str | None]:
    """(None, cuenta) si la cuenta del canal tiene el permiso (y, si se da `code`, el código es suyo y nuevo);
    (por qué no, cuenta) si no. El permiso se mira ANTES que el código: un código no se gasta en lo que no se puede.
    Un canal sin cuenta ligada (con cuentas en el servidor) lee y endurece sin código, y nada más. `action`: para qué
    se da el código, si el gate tiene que saberlo."""
    name = channel_account(channel)
    if name is None:
        if not load()["accounts"]:
            return tr("no account"), None
        if perm in ("read", "operate"):   # leer y endurecer no piden nada; un código que venga se ignora (O15)
            return None, None
        return channel_hint(channel), None
    a = load()["accounts"].get(name)
    if perm not in perms_of(a):
        return tr("the account {a} has no «{p}» permission", a=name, p=perm), name
    if code is not None:
        why = check_code(name, code, now, channel=channel, perm=perm, **({"action": action} if action else {}))
        if why:
            return why, name
    return None, name


def channel_warning(cfg: dict | None = None) -> str | None:
    """Un canal interactivo que no tiene cuenta propia (o quedó ligado al superadmin o a un admin, como se podía hasta
    la 0.1.1): se dice, con el comando para arreglarlo."""
    d = load()
    if not d["accounts"]:
        return None
    cfg = cfg if cfg is not None else (config.load_config() or {})
    used = []
    if (cfg.get("notify") or {}).get("telegram_interactive"):
        used.append("telegram")
    if (cfg.get("console") or {}).get("actions_from"):
        used.append("console")
    loose = [c for c in used if channel_account(c) is None]
    return "\n".join("⚠ " + channel_hint(c) for c in loose) or None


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


def init_superadmin(name: str, display: str, pw: str, by: str = "setup", language: str | None = None,
                    require_key_if_new: bool = False,
                    start_over: bool = False) -> tuple[bool, str, str | None, list | None]:
    """La primera cuenta: el superadmin. (hecho, motivo, secreto TOTP, semilla). Queda «pendiente» hasta su primer
    código válido. `require_key_if_new` (setup y `arx account init`; decisión 17 de 0.1.2): en una instalación nueva
    (`new_install`), accounts.require_key queda puesto; la primera llave de cada cuenta entra con su código."""
    name = clean_name(name)
    problem = name_problem(name) or password_problem(pw, name)
    if problem:
        return False, problem, None, None
    # alta12: con cualquier huella de que aquí ya hubo cuentas (o un Arx anterior), no hay «primera» cuenta libre: las
    # 12 palabras del superadmin (reclaim) o, si nadie puede comprobarlas, empezar de nuevo a la vista (start_over)
    traces = [] if load()["accounts"] else governed_traces()
    if traces and not start_over:
        return False, no_free_first_text(traces), None, None
    if traces and (blocker := start_over_blocker()):
        return False, blocker, None, None
    was_lost = lost()
    with config.locked("accounts"):
        d = load()
        if d["accounts"]:
            return False, tr("there are already accounts: the superadmin is {o}", o=owner() or "?"), None, None
        a, secret, seed = _new_account(name, display, "superadmin", [], pw, by, language)
        d["accounts"][name] = a
        _set_secret(name, secret)
        _save(d)
    cfg = config.load_config_disk() or {}
    fresh = not was_lost and new_install(cfg)
    cfg.pop("auth_word", None)            # la palabra deja de existir: nada vuelve a ella
    cfg.setdefault("accounts_since", _iso(_now()))
    if require_key_if_new and fresh and "require_key" not in (cfg.get("accounts") or {}):
        cfg["accounts"] = {**(cfg.get("accounts") or {}), "require_key": True}
    config.save_config(cfg)
    if traces:   # empezar de nuevo: crítico, por todos los canales, y lo de antes queda sin continuidad
        _record("accounts_start_over", "crit", tr("Arx accounts started over on this server: {name} is the new superadmin "
                                                   "(by {by}); what was before ({traces}) has no continuity from here",
                                                   name=name, by=by, traces=traces_text(traces)),
                account=name, traces=traces)
        _notify(tr("🚨 Arx: the accounts of this server were started over and {name} is the new superadmin. What was "
                   "before has no continuity. If it wasn't you, someone with root is taking over Arx on this server.",
                   name=name))
    elif was_lost:   # recrear el superadmin tras perder accounts.json: siempre con aviso crítico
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
    if role not in ("admin", "subadmin", "operator"):
        return False, tr("the role is admin, subadmin or operator (there is only one superadmin: use transfer)")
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
        announce("accounts", [name])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
    state = gate_state()
    if state == "silent":
        return False, gate_silent_text(), None, None
    if state == "rules" and (busy := tpm_not_ready()):
        return False, busy, None, None
    if state == "rules":   # 01-H2: el código de alta lo comprueba el gate con su foto y da el pase para completarla
        r = _ask_gate({"op": "authorize", "account": name, "perm": "self", "invite": str(code or "")})
        if not r or not r.get("ok"):
            return False, tr("wrong or expired enrollment code"), None, None
        _GATE.update(grant=r.get("grant"), account=name)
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
            _persist(d)
            return False, tr("wrong or expired enrollment code"), None, None
        secret, seed = totp.new_secret(), new_seed(language)
        a.update(pw=hash_pw(pw), seed=_seed_hash(seed_entropy(" ".join(seed))), status="pending")
        for k in ("invite", "invite_until", "invite_fails"):
            a.pop(k, None)
        vouch_base("accounts", d)   # K2: el aval, antes de la primera escritura de la orden (el secreto)
        _set_secret(name, secret)
        _save(d)
        announce("accounts", [name])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
    if role not in ("admin", "subadmin", "operator"):
        return False, tr("the role is admin, subadmin or operator (there is only one superadmin: use transfer)"), None, None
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
        vouch_base("accounts", d)   # el aval, antes de la primera escritura de la orden (el secreto)
        _set_secret(name, secret)
        _save(d, vouch=False)
        announce("accounts", [name])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
    _record("account_created", "med", tr("account {name} created as {role} by {actor}", name=name, role=role,
                                          actor=actor_name), account=name, role=role, by=actor_name)
    _notify(tr("👤 Arx: {actor} created the account {name} ({role}).", actor=actor_name, name=name, role=role))
    return True, "", secret, seed


def remove(actor_name: str, name: str) -> tuple[bool, str]:
    with config.locked("accounts"):
        d = load()
        actor, target = d["accounts"].get(actor_name), d["accounts"].get(name)
        if not target:
            return False, _no_account(name)
        if not actor or not can_manage(actor, target):
            return False, tr("{actor} cannot remove {name}", actor=actor_name, name=name)
        # K2: los avales de la orden, antes de su primera escritura (también el de sus equipos de arx remote)
        from arx.modules import remote
        rd = remote.load()
        if any(dev.get("account") == name for dev in rd["devices"].values()):
            vouch_base("remote", rd)
        d["accounts"].pop(name)
        for c in [c for c, n in (d.get("channels") or {}).items() if n == name]:
            d["channels"].pop(c)          # el canal vuelve a solo leer y endurecer (revisión 0.1.2, 01-M2)
        _save(d)
        _set_secret(name, None)
        if (bad := _took([name])):   # K5: con el cerrojo
            return bad
    kept = _drop_devices_of(name)
    _record("account_removed", "med", tr("account {name} removed by {actor}", name=name, actor=actor_name),
            account=name, by=actor_name)
    _notify(tr("👤 Arx: {actor} removed the account {name}.", actor=actor_name, name=name))
    if kept:
        return True, tr("account {name} removed, but its remote devices were not ({ids}):  sudo arx remote remove <id>",
                        name=name, ids=", ".join(kept)) + _custody_short(d)
    return True, tr("account {name} removed", name=name) + _custody_short(d)


def _custody_short(d: dict) -> str:
    """What is in custody and is left without two people who can sign, in lines of its own (nothing otherwise)."""
    from arx.modules import custody
    return "".join("\n⚠ " + x for x in custody.left_short(d["accounts"]))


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
        announce("accounts", [name])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
    _record("account_perms", "med", tr("permissions of {name}: {old} → {new} (by {actor})", name=name,
                                        old=",".join(old) or "—", new=",".join(perms) or "—", actor=actor_name),
            account=name, by=actor_name)
    return True, tr("permissions of {name}: {p}", name=name, p=", ".join(perms) or "—")


def set_custodian(actor_name: str, name: str, on: bool) -> tuple[bool, str]:
    """The custodian mark (arx custody): that account can sign what comes out of custody. It gives no other permission.
    Only the superadmin puts it or takes it away."""
    with config.locked("accounts"):
        d = load()
        actor, target = d["accounts"].get(actor_name), d["accounts"].get(name)
        if not target:
            return False, _no_account(name)
        if not actor or actor.get("role") != "superadmin" or name == actor_name:
            return False, tr("only the superadmin says who is a custodian, and never of their own account")
        if bool(target.get("custodian")) == bool(on):
            return True, tr("{name} already was a custodian", name=name) if on else \
                tr("{name} was not a custodian", name=name)
        if on:
            target["custodian"] = True
        else:
            target.pop("custodian", None)
        _save(d)
        if (bad := _took([name])):
            return bad
    _record("account_custodian", "med", tr("{name} is now a custodian (by {actor})", name=name, actor=actor_name) if on
            else tr("{name} is no longer a custodian (by {actor})", name=name, actor=actor_name),
            account=name, by=actor_name)
    if on and target.get("status") != "active":
        _notify(tr("👤 Arx: {actor} made {name} a custodian: it can sign what comes out of custody 72 hours after that "
                   "account is active.", actor=actor_name, name=name))
        return True, tr("{name} is now a custodian: it can sign what comes out of custody 72 hours after that account is "
                        "active", name=name)
    if on:
        _notify(tr("👤 Arx: {actor} made {name} a custodian: it can sign what comes out of custody 72 hours from now.",
                   actor=actor_name, name=name))
        return True, tr("{name} is now a custodian: it can sign what comes out of custody 72 hours from now", name=name)
    _notify(tr("👤 Arx: {actor} took the custodian mark from {name}.", actor=actor_name, name=name))
    return True, tr("{name} is no longer a custodian", name=name) + _custody_short(d)


def _drop_devices_of(name: str) -> list[str]:
    """Quita los equipos de arx remote de esa cuenta; devuelve los que no se pudieron quitar (K2: se dice, no se calla)."""
    from arx.modules import remote
    try:
        d = remote.load()
    except Exception as _err:  # noqa: BLE001
        return ["?"]
    kept = []
    for did in [did for did, dev in d["devices"].items() if dev.get("account") == name]:
        try:
            if not remote.remove_device(did):
                kept.append(did)
        except Exception:  # noqa: BLE001 - BaseRefused o el disco: queda dicho en lo que devuelve la orden
            kept.append(did)
    return kept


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
        announce("accounts", [])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
        announce("accounts", [to, tr_["from"]])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
        announce("accounts", [])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
        announce("accounts", [])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
        announce("accounts", [new])   # 01-H2: el gate adopta lo que esta cuenta puede cambiar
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
    state = gate_state()
    if state == "silent":
        return False, gate_silent_text(), None, None
    if state == "rules" and (busy := tpm_not_ready()):
        return False, busy, None, None
    if state == "rules":   # 01-H2: la semilla la comprueba el gate con el hash de su foto
        r = _ask_gate({"op": "authorize", "account": name, "perm": "self", "seed": str(seed_text or "")})
        if not r or not r.get("ok"):
            _record("account_recover_failed", "high", tr("account {name}: wrong recovery seed", name=name), account=name)
            return False, tr("the recovery words do not match"), None, None
        _GATE.update(grant=r.get("grant"), account=name)
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a:
            return False, _no_account(name), None, None
        if ent is None or not verify_pw(ent.hex(), a.get("seed")):
            a["seed_fails"] = int(a.get("seed_fails") or 0) + 1
            _persist(d)
            _record("account_recover_failed", "high", tr("account {name}: wrong recovery seed", name=name), account=name)
            return False, tr("the recovery words do not match"), None, None
        before, before_secret = json.loads(json.dumps(a)), _secret_of(name)   # por si el gate no lo toma
        secret, seed = totp.new_secret(), new_seed(language)
        a.update(pw=hash_pw(new_pw), seed=_seed_hash(seed_entropy(" ".join(seed))), status="pending",
                 totp_counter=-1, throttle={}, seed_fails=0, recovered_at=_iso(_now()))
        had_keys = len(keys_of(a))
        # 0.1.2 (01-H1): quien recupera con la semilla puede haber perdido también su llave: se quitan todas y da de
        # alta la nueva (la semilla no está en el servidor: root solo no puede usar este camino para quitarlas)
        for k in ("fails", "locked_until", "keys", "nonces"):   # y los campos del bloqueo único de antes de la 0.1.2
            a.pop(k, None)
        vouch_base("accounts", d)   # K2: el aval, antes de la primera escritura de la orden (el secreto)
        _set_secret(name, secret)
        _save(d)
        if (bad := _took([name])):   # K5: con el cerrojo
            # el gate no lo tomó (p. ej. el TPM dejó de contestar entretanto): lo de antes otra vez, para que las mismas
            # 12 palabras valgan al repetirlo (si no, el disco tendría ya la semilla nueva y el gate la de antes)
            with contextlib.suppress(Exception):
                d = load()
                d["accounts"][name] = before
                _set_secret(name, before_secret or None)
                _save(d, vouch=False)   # justo lo que el gate sigue reconociendo: nada que avalar
            return bad + (None, None)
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
            return False, _no_account(name)
        d["accounts"][name]["pw"] = hash_pw(new_pw)
        _save(d)
        if (bad := _took([name])):
            return bad
    _record("account_passwd", "med", tr("account {name} changed its security key", name=name), account=name)
    return True, tr("security key changed")


# ── el cliente del gate (01-H2): donde corre un gate con cuentas, él comprueba ──
_GATE: dict = {"seen": False, "grant": None, "account": None}


def _ask_gate(req: dict, timeout: float = 20.0) -> dict | None:
    try:
        from arx.modules import selfprotect
        return selfprotect.ask_relaying(req, timeout=timeout)   # sin gate, el relevo de una actualización
    except Exception:  # noqa: BLE001 - sin gate (otro sistema, una prueba) se comprueba aquí, como siempre
        return None


def gate_rules() -> bool:
    """¿Corre un gate que tiene cuentas en su foto? Entonces las credenciales las comprueba él, no este proceso."""
    st = _ask_gate({"op": "status"}, timeout=3.0)
    if st and st.get("accounts"):
        _see_gate()
        return not st.get("going")   # el que se está yendo ya no comprueba nada: manda y calla, hasta que esté el siguiente
    return False


def _see_gate() -> None:
    """Este proceso habla con un gate que manda: desde ahora le anuncia lo que escribe en los ficheros vigilados."""
    _GATE["seen"] = True
    if _on_write not in config._write_observers:
        config._write_observers.append(_on_write)


def _forget_gate() -> None:
    """Olvida al gate (para las pruebas: cada una empieza sin haber visto ninguno)."""
    _GATE.update(seen=False, grant=None, account=None)
    _ATTEST.clear()
    _ATTESTED.clear()
    if _on_write in config._write_observers:
        config._write_observers.remove(_on_write)


GATE_SILENT_RETRY_S = (0.5, 1.5)


def gate_state() -> str:
    """«rules» (contesta un gate con cuentas), «silent» (mandaba —lo vio este proceso o lo dice su marca— y no contesta,
    tras reintentar) o «none» (no hay gate con cuentas: se comprueba aquí, como siempre). Revisión 0.1.2 (O5): con el
    gate atascado, `gate_rules()` daba False y la CLI comprobaba en silencio contra accounts.json; lo que escribía no se
    le anunciaba y salía como manipulación."""
    if gate_rules():
        return "rules"
    if _GATE["seen"] or governs_mark():
        for wait in GATE_SILENT_RETRY_S:
            time.sleep(wait)
            if gate_rules():
                return "rules"
        return "silent"
    return "none"


def tpm_not_ready() -> str | None:
    """Con un gate que manda y TPM en la máquina: ¿puede guardar ya, sellado, un secreto de código nuevo? Si no, por
    qué. Un alta o un cambio de código hechos mientras no se pueda guardar sellado se perderían si el gate se reiniciara
    antes, y su dueño acabaría con sus 12 palabras: no se dan por hechos (ni se gasta el código ni se enseña un secreto
    nuevo); se repite cuando el TPM conteste."""
    try:
        from arx.modules import selfprotect
        st = selfprotect.ask_gate({"op": "status"}, timeout=3.0) or {}
    except Exception:  # noqa: BLE001 - sin gate que conteste, lo dice gate_state
        return None
    # sin llave porque el núcleo guarda el valor de autorización para un conjunto que se quedó, o porque la de antes no
    # abre aquí: la salida con las 12 palabras la deja aparte y hace otra; solo «el TPM no contesta» espera
    if st.get("totp_tpm") and not st.get("totp_sealed") and st.get("totp_key_why") not in ("denied", "gone"):
        return tr("the TPM does not answer yet, so Arx's gate cannot keep a new code sealed: nothing was done (no code "
                  "was used, no new secret was given). Repeat it in a minute")
    return None


def _gate_unit_state() -> tuple[str, str]:
    """(LoadState, ActiveState) de arx-gate.service; («», «») si no se sabe."""
    from arx.modules import selfprotect
    got = selfprotect._systemd_show("arx-gate.service", ("LoadState", "ActiveState"))
    return got.get("LoadState", ""), got.get("ActiveState", "")


def gate_fix() -> str:
    """La orden que lo arregla (verificación O-N1 y O-N5): vivo pero sordo, reiniciarlo; sin la unidad (tras un
    `apt remove` sin purge), instalar el servicio; parado, arrancarlo."""
    load, active = _gate_unit_state()
    if load == "not-found":
        return "sudo arx service install  (arx-gate.service is not installed)"
    if active in ("active", "activating", "reloading"):
        return "sudo systemctl restart arx-gate"
    return "sudo systemctl start arx-gate"


def _gate_refused() -> tuple[int, str] | None:
    """El proceso de arx-gate.service que está en marcha y que Arx no toma por su gate, con el porqué: no es que no
    conteste, y reiniciarlo no lo arregla. None si no hay ninguno."""
    from arx.modules import selfprotect
    refused = {p: why for p, why in dict(selfprotect._refused.get("arx-gate.service") or {}).items()
               if selfprotect._stat(p) is not None}
    return max(refused.items()) if refused else None


def gate_silent_text() -> str:
    refused = _gate_refused()
    if refused is not None:
        return tr("Arx's gate is running (process {pid}), but it is not taken as Arx's: {why}. It is the one that checks "
                  "the accounts: nothing was authorized. Look at its unit:  systemctl cat arx-gate.service  (keep only "
                  "limits, priorities, order, restarts, isolation or a proxy)", pid=refused[0], why=refused[1])
    return tr("Arx's gate is not answering, and it is the one that checks the accounts: nothing was authorized. "
              "Fix:  {cmd}", cmd=gate_fix())


def gate_was_ruling() -> bool:
    """¿Este proceso ya vio a un gate con cuentas? (el guardián: si después calla, lo que afloja falla cerrado)"""
    return bool(_GATE["seen"])


def governed() -> bool:
    """¿Este servidor se gobierna con cuentas? Lo dice el disco o, si lo borraron, la foto del gate (01-H3), o la marca
    que el gate dejó (revisión S4: con el gate parado y las cuentas borradas, no es «sin cuentas»)."""
    return exist() or gate_rules() or governs_mark()


def gate_silent() -> bool:
    """¿El gate mandaba (lo vio este proceso o lo dice su marca) y ahora no contesta, o volvió sin cuentas?"""
    return (gate_was_ruling() or governs_mark()) and not gate_rules()


ANNOUNCE_RETRY_S = (0.5, 1.0, 2.0)   # el guardián recién arrancado: lo que el gate puede tardar en reconocerlo


def announce(file: str, targets=None, sha256=None) -> dict | None:
    """Le dice al gate que este proceso, con el pase que tiene, acaba de cambiar ese fichero (y, en cuentas, cuáles):
    el gate lo adopta si quien tiene el pase puede hacer ese cambio. Sin gate con cuentas, nada.

    Actualizar 0.1.2: no hace falta haber hablado antes con el gate. El guardián recién arrancado escribe sus ficheros
    (pkgseal-keys.gpg, trusttime.json…) en sus primeros barridos; antes se los callaba y el gate los daba por cambiados
    por otro. Y si el gate aún no lo reconoce como el guardián (acaba de arrancar), se lo vuelve a decir unos segundos."""
    if not _GATE["seen"] and not gate_rules():
        return None
    req = {"op": "wrote", "file": file, "grant": _GATE["grant"]}
    if targets is not None:
        req["targets"] = sorted({str(t) for t in targets})
    from arx.modules import selfprotect
    sent = []
    if file == "accounts" and isinstance(sha256, dict):
        # `arx protect adopt`: lo que se enseñó (sus huellas); el gate lo lee del disco y solo vale si sigue siendo eso
        req["sha256"] = {k: v for k, v in sha256.items() if k in ("accounts", "secrets") and isinstance(v, str)}
    elif file == "accounts":
        # V4: lo que este proceso escribió en accounts.json y secrets.json, tal cual; el gate decide con eso, sin releer
        # el disco (de un fichero que no se manda no toma nada; si el disco diverge, lo avisa el vigilante)
        content = {}
        for name, path in (("accounts", _path()), ("secrets", config.secrets_path())):
            if (got := config.written_content(path)) is not None:
                content[name] = base_view("accounts", got) if name == "accounts" else got   # X1: lo que se compara
                sent.append(path)
        if isinstance(content.get("secrets"), dict) and targets is not None:
            # de secrets.json, solo los secretos de las cuentas que la orden declara (el resto lo escriben otras partes
            # de Arx con lo que leyeron entonces)
            box = content["secrets"].get("accounts_totp") or {}
            content["secrets"] = {"accounts_totp": {n: v for n, v in box.items() if n in set(map(str, targets))}}
        req["content"] = content
    elif file in ("config", "mode", "pause", "remote") and sha256 is None \
            and (got := config.written_content(selfprotect._watched_path(file))) is not None:
        req["content"] = base_view("remote", got) if file == "remote" else got     # V4: lo escrito (X1: lo que decide)
        sent.append(selfprotect._watched_path(file))
        if file == "config" and (ch := list_changes(config.config_before(), got)):
            req["change"] = {"lists": ch}   # pase-claves: lo que esta orden añade y quita en cada lista
    else:
        # revisión global (M2): la huella de lo que este proceso escribió (config.write_json la recuerda); el gate solo
        # lo adopta si el fichero sigue siendo eso
        if sha256 is None:
            sha256 = config.written_sha256(selfprotect._watched_path(file))
        if sha256 is not None:
            req["sha256"] = sha256
    r = _ask_gate(req, timeout=10.0)
    if r is None and req.get("grant") and not config.in_service():
        r = _announce_again(req)   # el gate no contestó (se reiniciaba): esta orden se lo repite en cuanto vuelva
    elif r is not None and r.get("why") == "grant" and req.get("grant") and not config.in_service():
        r = _ask_gate({**req, "relay": True}, timeout=10.0)   # ya volvió: su pase es del gate de antes (Y5)
    if config.in_service():
        for wait in ANNOUNCE_RETRY_S:
            if r is None or r.get("ok") or r.get("why") != "grant":
                break
            time.sleep(wait)
            r = _ask_gate(req, timeout=10.0)
    if r is not None and r.get("ok"):
        for path in sent:
            config.forget_written(path)   # tomado: lo siguiente que se anuncie es lo que se escriba después
    return r


ANNOUNCE_WAIT_S = 60.0     # lo que una orden espera a que vuelva un gate que se reiniciaba, para repetirle su anuncio
_sleep = time.sleep


def _announce_again(req: dict) -> dict | None:
    """Y5: el gate no contestó al anuncio (se estaba reiniciando). La propia orden, que tiene el pase en memoria, espera
    a que vuelva y se lo repite: el gate nuevo acepta un pase del anterior solo de este mismo proceso (pid y arranque
    que dejó sellados con la huella del pase). Sin fichero intermedio."""
    until = time.monotonic() + ANNOUNCE_WAIT_S
    told = False
    while time.monotonic() < until:
        if not told:
            print(tr("Arx's gate is restarting: waiting for it to take this change…"), file=sys.stderr, flush=True)
            told = True
        _sleep(1.0)
        r = _ask_gate({**req, "relay": True}, timeout=10.0)
        if r is not None:
            return r
    return None


GATE_GONE_S = 3.0          # entre parar y arrancar, systemd da la unidad por parada un instante
GATE_PENDING_S = 20.0      # lo que tarda un gate recién arrancado en tener los secretos de las cuentas
CODE_AGAIN_S = 25.0        # un código tecleado hace menos que esto aún vale para el gate que vuelve


def wait_gate_coming(grace: float = 0.0) -> bool:
    """El gate que manda no contesta: si es que systemd lo está arrancando o reiniciando, la orden espera a que vuelva
    (hasta ANNOUNCE_WAIT_S). False en cuanto se sabe que no viene: parado, roto o en marcha y sin contestar. `grace`:
    segundos que se le dan aunque no se le vea moverse (acaba de dejar de contestar)."""
    from arx.modules import selfprotect
    now = time.monotonic()
    until, still = now + ANNOUNCE_WAIT_S, now + grace
    told = False
    while True:
        # primero la unidad y después la pregunta: un gate que acaba de arrancar entre las dos sí contesta
        moving = now < until and _gate_unit_state()[1] in selfprotect.TRANSIENT_STATES
        if gate_rules():
            return True
        now = time.monotonic()
        if moving:
            still = now + GATE_GONE_S
            if not told:
                print(tr("Arx's gate is starting: waiting for it…"), file=sys.stderr, flush=True)
                told = True
        if now >= min(until, still):
            return False
        _sleep(0.5)
        now = time.monotonic()


def _state_for_order(channel: str = LOCAL) -> str:
    """`gate_state` para una orden de la terminal: a un gate que está arrancando se le espera. Los hilos del servicio y
    las sesiones ya autenticadas, no."""
    state = gate_state()
    if state == "silent" and channel == LOCAL and not _PRE and not config.in_service() and wait_gate_coming():
        return "rules"
    return state


def _gate_run() -> str:
    """Qué proceso es ahora el gate, según systemd: si cambia, se reinició. «» si no se sabe."""
    from arx.modules import selfprotect
    return str(selfprotect._systemd_show("arx-gate.service", ("MainPID",)).get("MainPID") or "")


UNTAKEN_ALARM_S = 900.0   # revisión S2: tanto tiempo sin que el gate tome lo que el guardián tiene que escribir, se dice
_UNTAKEN: dict = {}       # fichero → {"since": la primera negativa, "last": la última} (monotónico)


def _untaken_clock() -> float:
    return time.monotonic()


def announce_intent(file: str, sha256: str) -> str:
    """Ver _announce_intent. Y apunta desde cuándo el gate no toma lo de ese fichero, y la última vez que se negó
    (untaken_findings)."""
    said = _announce_intent(file, sha256)
    note_untaken(file, said != "wait")
    return said


def note_untaken(file: str, taken: bool) -> None:
    """Lo que el gate no tomó (o no selló) de ese fichero, para untaken_findings; `taken`: ya lo tomó."""
    if taken:
        _UNTAKEN.pop(file, None)
        return
    now = _untaken_clock()
    _UNTAKEN.setdefault(file, {"since": now, "last": now})["last"] = now


def _retry_untaken(file: str) -> None:
    """Revisión T1: trusttime.json y maintainers.pinned se reintentan de tarde en tarde (la siguiente hora firmada, la
    siguiente consulta): antes de avisar, el barrido lo vuelve a pedir. Si ya no hay nada pendiente, se olvida.
    pkgseal.json y sus llaves los reintenta su propia pasada (al minuto, y cada vez más tarde)."""
    try:
        if file == "trusttime":
            from arx.modules import trusttime
            left = trusttime.retry_pending()
        elif file == "maintainers":
            from arx import relsig
            left = relsig.retry_pending()
        else:
            return
    except Exception:  # noqa: BLE001 - reintentar nunca rompe el barrido
        return
    if left is None:
        _UNTAKEN.pop(file, None)


def untaken_findings(now: float | None = None) -> list[dict]:
    """En cada barrido del guardián: lo que el gate lleva UNTAKEN_ALARM_S sin tomar (lo que solo escribe el guardián
    se queda sin escribir mientras tanto). Alto: o el gate no reconoce al guardián, o no le contesta. Solo si la
    última petición, hecha pasado ese plazo, también se negó (T1): lo que no se ha vuelto a pedir, se pide antes."""
    now = _untaken_clock() if now is None else now
    for f in [f for f, st in list(_UNTAKEN.items())
              if now - st["since"] >= UNTAKEN_ALARM_S and st["last"] - st["since"] < UNTAKEN_ALARM_S]:
        _retry_untaken(f)
    late = sorted(f for f, st in _UNTAKEN.items() if st["last"] - st["since"] >= UNTAKEN_ALARM_S)
    if not late:
        return []
    mins = int((now - min(_UNTAKEN[f]["since"] for f in late)) // 60)
    return [{"sev": "high", "kind": "self_writes_untaken", "item": "|".join(late),
             "detail": tr("Arx's gate has not taken what the guard has to write for {m} min ({files}): Arx keeps it "
                          "unwritten and asks again later", m=mins, files=", ".join(late)),
             "why": tr("the gate does not recognize the guard or does not answer it; until it does, the package seal "
                       "and the trusted time are not updated: look at arx status and the gate's journal"),
             "fp_key": f"self_writes_untaken|{'|'.join(late)}"}]


def _announce_intent(file: str, sha256: str) -> str:
    """Antes de escribir un fichero que solo escribe el guardián (pkgseal.json, pkgseal-keys.gpg, trusttime.json,
    maintainers.pinned): la huella de lo que va a escribir. El gate reconoce ese contenido aunque el anuncio de después
    (`announce`) le llegue tarde; lo que escriba otro sigue siendo un aviso crítico. Solo el guardián del servicio.

    Devuelve «ok» (el gate tiene la huella: escribir), «none» (no hay gate que mande, o es uno que no conoce el anuncio
    previo: escribir como siempre) o «wait» (hay un gate que manda y no la tomó tras los reintentos: NO escribir; quien
    llama lo deja para la vuelta siguiente, y así nunca hay un fichero vigilado escrito sin que el gate lo sepa)."""
    if not config.in_service():
        return "none"
    if not _GATE["seen"] and not gate_rules():
        return "wait" if governs_mark() else "none"
    req = {"op": "wrote", "file": file, "intent": True, "sha256": sha256}
    r = _ask_gate(req, timeout=5.0)
    for wait in ANNOUNCE_RETRY_S:   # recién arrancado, el gate puede tardar en reconocerlo; o no contestó a tiempo
        if r is not None and (r.get("ok") or r.get("why") not in ("grant", "busy")):
            break
        time.sleep(wait)
        r = _ask_gate(req, timeout=5.0)
    if r is not None and r.get("ok"):
        return "ok"
    if r is not None and r.get("why") not in ("grant", "busy"):
        return "none"   # un gate de antes del anuncio previo (contesta «changed»): como siempre
    return "wait"


_ATTEST: dict = {}
UNATTESTED_ALARM_S = 10.0     # lo que se espera al anuncio de quien escribió antes de dar por huérfano el fichero


def attested(key: str, now: float | None = None) -> bool:
    """¿El gate reconoce lo que hay en mode.json o pause.json como dejado por alguien con cuenta? Lo pregunta el
    guardián antes de obedecer algo que afloja (revisión 0.1.2, 01-H2: bastaba escribir el fichero como root).
      · sin gate con cuentas: sí, como siempre (ahí no hay autoprotección que mantener);
      · con él: lo que diga;
      · si este proceso ya lo vio mandar y ahora no contesta: no. Lo que afloja falla cerrado."""
    now = _now() if now is None else now
    digest = _file_digest(key)
    from arx.modules import selfprotect
    try:   # lo que leyó este proceso: el gate contesta sobre eso (con dos vistas del disco, no sobre la suya)
        seen = selfprotect.watched_print(selfprotect.read_watched(key))
    except Exception:  # noqa: BLE001 - sin poder leerlo, que el gate no lo dé por bueno
        seen = "?"
    r = _ask_gate({"op": "attest", "file": key, "seen": seen}, timeout=3.0)
    if r is None:
        # revisión O4: el gate mandaba y ahora calla. Lo que ya dio por bueno (el mismo contenido) se sigue respetando
        # hasta que acabe; lo que no vio, no
        ok = not gate_was_ruling() or _ATTESTED.get(key) == digest
        _ATTESTED["silent"] = gate_was_ruling()
    elif not r.get("accounts"):
        ok = True
    else:
        _see_gate()
        ok = bool(r.get("same"))
        _ATTESTED["silent"] = False
        if r.get("held") is True:         # es la que se dejó, en espera de quien responda por el arranque: lo dice el gate
            _ATTEST.pop(key, None)
            return False
        if ok:
            _ATTESTED[key] = digest
    if ok:
        _ATTEST.pop(key, None)
    else:
        _ATTEST.setdefault(key, {"since": now, "told": False})
    return ok


_ATTESTED: dict = {}


def _file_digest(key: str) -> str:
    try:
        path = config.config_path() if key == "config" else (config.config_dir() / "remote.json" if key == "remote"
                                                              else config.state_dir() / f"{key}.json")
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


def attest_silent() -> bool:
    """¿La última consulta encontró al gate callado (después de haber mandado)?"""
    return bool(_ATTESTED.get("silent"))


def unattested_alarm(key: str, now: float | None = None) -> bool:
    """True UNA vez, cuando ese fichero lleva UNATTESTED_ALARM_S sin que el gate lo reconozca (quien lo escribe con su
    cuenta lo anuncia en milisegundos: esperar evita avisar de una carrera)."""
    now = _now() if now is None else now
    st = _ATTEST.get(key)
    if not st or st["told"] or now - st["since"] < UNATTESTED_ALARM_S:
        return False
    st["told"] = True
    return True


def session_auth(name: str, perm: str, action: str, ask_code, ask_key, ask=None,
                 channel: str = LOCAL) -> tuple[str | None, str | None]:
    """Lo sensible de `arx remote`: la clave de la cuenta y su segundo factor, comprobados JUNTOS (por el gate si
    manda). Primero se pide el código y después la clave, como siempre; con una cuenta con llaves y algo crítico, la
    clave y la firma. Devuelve (por qué no, o None; el pase del gate si lo hay)."""
    ask = ask or _input
    state = gate_state()
    if state == "silent":
        return gate_silent_text(), None
    if state == "rules":
        b = _ask_gate({"op": "auth_begin", "account": name, "perm": perm, "action": action, "channel": channel})
        if not b or not b.get("ok"):
            return _gate_why(name, channel, None), None
        req = {"op": "authorize", "account": name, "perm": perm, "action": action, "channel": channel}
        if b.get("need") == "sig":
            ch = b.get("challenge") or {}
            if b.get("code_too"):   # tmpleak4: el primer uso de una llave cuyo contador se perdió
                req["code"] = ask_code()
            req["key"] = ask_key()
            req.update(sig=sign_flow({"keys": [{"blob": x} for x in b.get("keys") or []]}, str(ch.get("text") or ""),
                                     ask), nonce=ch.get("nonce"))
        else:
            req["code"] = ask_code()
            req["key"] = ask_key()
        r = _ask_gate(req)
        if not r or not r.get("ok"):
            return _gate_why(name, channel, r), None
        _GATE.update(grant=r.get("grant"), account=name)
        if isinstance(r.get("rehash"), dict):
            _store_rehash(name, r["rehash"])
        return None, r.get("grant")
    a = load()["accounts"].get(name)
    if a and needs_key(a, perm):
        pw = ask_key()
        ch = challenge(name, perm, action)
        return authenticate(name, pw, None, channel=channel, sig=sign_flow(a, ch["text"], ask), challenge=ch,
                            perm=perm), None
    code = ask_code()
    return authenticate(name, ask_key(), code, channel=channel, perm=perm), None


_WATCHED = {"config.json": "config", "mode.json": "mode", "pause.json": "pause"}


_ANNOUNCED: dict = {}   # lo que contestó el gate al último anuncio automático de cada fichero (para quien escribió)


def last_announced(key: str, forget: bool = False) -> dict | None:
    """La respuesta del gate al último anuncio automático de config, mode o pause de este proceso (`forget`: y se
    olvida, antes de escribir otra vez)."""
    return _ANNOUNCED.pop(key, None) if forget else _ANNOUNCED.get(key)


def tell_dest(content: dict | None = None) -> None:
    """Le dice al gate los secretos de destino que esta orden escribió (por omisión, los que hay) y los que quitó, que
    también salen de donde los guarda él (0.1.3)."""
    from arx.modules import destkeys, selfprotect
    gone = destkeys.take_drops()
    if not _GATE["seen"] or not _GATE.get("grant"):
        _tell_not_dropped(destkeys.undrop(gone))
        return
    _ANNOUNCED["dest"] = _ask_gate({"op": "dest_wrote", "grant": _GATE["grant"],
                                    "content": selfprotect.dest_entries(config.load_secrets() if content is None else content),
                                    **({"drop": gone} if gone else {})}, timeout=10.0)
    if gone and (_ANNOUNCED["dest"] is None or _ANNOUNCED["dest"].get("why") == "wait"):
        _tell_not_dropped(destkeys.undrop(gone))
    _tell_dest_held(_ANNOUNCED["dest"])


def _tell_not_dropped(names: list) -> None:
    if names:
        print(tr("⚠ Arx's gate could not remove {n} now and still keeps it. Run the command again in a moment.",
                 n=", ".join(names[:8])), file=sys.stderr)


def _on_write(path) -> None:
    """Cada escritura de config.json, mode.json o pause.json hecha por un proceso que habla con el gate se le anuncia
    (config._write_observers). Las de cuentas no pasan por aquí: cada operación declara qué cuentas tocó."""
    if getattr(path, "name", "") == "secrets.json" and _GATE["seen"] and _GATE.get("grant") and not _GATE.get("quiet"):
        try:   # los secretos de destino que esta orden escribió: el gate renueva las huellas de los suyos
            if path.parent == config.config_dir() and (got := config.written_content(path)) is not None:
                # S3: lo que esta orden escribió (no lo que haya en el disco cuando el gate lo atienda)
                tell_dest(got)
        except Exception:  # noqa: BLE001 - anunciar nunca rompe una escritura
            pass
    key = _WATCHED.get(getattr(path, "name", ""))
    if key and _GATE["seen"] and not _GATE.get("quiet"):
        try:
            if path.parent in (config.config_dir(), config.state_dir()):
                _ANNOUNCED[key] = announce(key)
                _tell_held(key, _ANNOUNCED[key])
        except Exception:  # noqa: BLE001 - anunciar nunca rompe una escritura
            pass


def _without(items: list, drop: list) -> list:
    out = list(items)
    for x in drop:
        if x in out:
            out.remove(x)
    return out


def list_changes(before, after) -> dict:
    """{clave plana: {"add": […], "remove": […](, "order": la lista)}} de cada lista de config.json que esta orden
    cambió: lo que hay después y no antes, y al revés (lo que ya había, puesto a mano o no, no es de la orden)."""
    from arx.modules import selfprotect
    if not isinstance(after, dict):
        return {}
    a, b = selfprotect._flat(before if isinstance(before, dict) else {}), selfprotect._flat(after)
    out = {}
    for k in sorted(set(a) | set(b)):
        old, new = a.get(k), b.get(k)
        if not (isinstance(old, list) or isinstance(new, list)) or old == new:
            continue
        old_l, new_l = (old if isinstance(old, list) else []), (new if isinstance(new, list) else [])
        add, remove = _without(new_l, old_l), _without(old_l, new_l)
        ch = {"add": add, "remove": remove}
        if _without(old_l, remove) + add != new_l:
            ch["order"] = new_l
        out[k] = ch
    return out


def _tell_dest_held(reply) -> None:
    if (reply or {}).get("why") == "wait":
        print(tr("⚠ Arx's gate is still checking its state (the TPM has not answered yet): what this command wrote in "
                 "secrets.json is not vouched yet. Run the command again in a moment."), file=sys.stderr)
        return
    held = [str(e) for e in ((reply or {}).get("held") or [])]
    if held:
        print(tr("⚠ secrets.json also has {entries} that no account set: this command does not vouch them, so Arx does "
                 "not use them. If they are yours:  sudo arx protect adopt", entries=", ".join(held[:8])),
              file=sys.stderr)


_TOLD_HELD: set = set()


def _tell_held(key: str, reply: dict | None) -> None:
    """Lo que el pase de esta orden no cubre se queda fuera (lo del disco que nadie avaló): se dice en claro, una vez
    por clave y proceso, con cómo aceptarlo o quitarlo. Solo a una persona (con su pase), no al guardián."""
    extra = (reply or {}).get("extra") if isinstance((reply or {}).get("extra"), dict) else {}
    held = [str(k) for k in ((reply or {}).get("held") or []) if str(k) not in _TOLD_HELD and str(k) not in extra]
    if key != "config" or not _GATE.get("grant") or (reply or {}).get("custody"):     # eso lo dice la orden
        return
    for k, items in extra.items():
        # una lista que esta orden cambió y que en el disco tiene además lo que nadie avaló: la orden no se toma
        print(tr("⛔ {key} in config.json also has what no account vouched: {items}. This command did not change it: "
                 "vouch that apart (with the permission it asks for:  sudo arx protect adopt) or remove it, and run "
                 "the command again.", key=k, items="; ".join(str(x)[:120] for x in (items or [])[:4])),
              file=sys.stderr)
    if not held:
        return
    _TOLD_HELD.update(held)
    print(tr("⚠ config.json also has changes that no account vouched in {keys}: this command does not vouch them, so "
             "they stay out. To accept them:  sudo arx protect adopt  · or put them back as they were.",
             keys=", ".join(held[:8]) + ("…" if len(held) > 8 else "")), file=sys.stderr)


@contextlib.contextmanager
def unannounced():
    """Lo que se escribe dentro no se le anuncia al gate: `arx protect revert` escribe lo que el gate ya tiene (su foto),
    no un cambio de quien lo pide. Lo escrito no queda pendiente de anunciar."""
    was = _GATE.get("quiet")
    _GATE["quiet"] = True
    try:
        yield
    finally:
        _GATE["quiet"] = was
        from arx.modules import selfprotect
        for path in (_path(), config.secrets_path(), *(selfprotect._watched_path(k)
                                                       for k in ("config", "mode", "pause", "remote"))):
            config.forget_written(path)


def _took(names: list) -> tuple | None:
    """Con el gate mandando, tras un cambio que quita o cambia un secreto (borrar una cuenta, cambiar su clave, quitar
    una llave, recuperarla): ¿lo tomó? None si sí (o no hay gate); si no, (False, por qué). Revisión 0.1.2 (S6): la CLI
    decía «cuenta borrada» o «clave cambiada» aunque el gate no contestara o lo rechazara, y en el gate seguía valiendo
    lo de antes. Si no contesta se reintenta; si lo rechaza, no."""
    if not _GATE["seen"]:
        return None
    why = "?"
    for i in range(3):
        r = announce("accounts", names)
        if r and r.get("ok") and not set(names) & set(r.get("refused") or []):
            return None
        if r is not None and r.get("why") == "tpm":
            # con TPM y sin poder guardar sellado el secreto nuevo: no se da por hecho; se repite cuando conteste
            return False, tr("the TPM does not answer yet, so Arx's gate cannot keep a new code sealed: nothing was "
                             "done (no code was used, no new secret was given). Repeat it in a minute")
        if r is not None:
            why = tr("it refused it")
            break
        why = tr("it did not answer")
        time.sleep(0.5 * (i + 1))
    detail = tr("the change to {names} is in the accounts file, but Arx's gate did not take it ({why}): there it is "
                "still as it was", names=", ".join(names), why=why)
    _record("account_change_untaken", "high", detail, accounts=names)
    return False, detail + ". " + tr("Try again:  sudo arx protect adopt  (or the same command)")


def _gate_why(name: str, channel: str, r: dict | None) -> str:
    if not r:
        return tr("Arx's gate did not answer: nothing was authorized (is arx-gate running?  systemctl status arx-gate)")
    why = r.get("why")
    if why in ("locked", "closed"):
        return _blocked_text(name, _channel_kind(r.get("channel") or channel),
                             ("closed" if why == "closed" else "wait", int(r.get("wait") or 1)))
    if why == "channel":
        return tr("Arx's gate does not see this request come from {channel}, so it did not check the code. If Arx has "
                  "just started, try again in a few seconds; for arx remote, check on the server that the device is "
                  "enrolled, active and of this account:  sudo arx remote status", channel=_channel_kind(channel))
    if why == "account":
        return tr("unknown or disabled account, or it has no permission for this")
    if why == "used":
        return USED_TEXT()
    if why == "nokey":
        return nokey_text(name)
    if why == "key_code":
        return tr("this once, the security key also needs the account's authenticator code (the gate could not keep "
                  "its counter): run the command again")
    if why == "challenge":
        return tr("that signature is for another challenge or another action, or it came too late: run the command "
                  "again and sign the new challenge")
    if why == "going":
        return tr("Arx's gate is restarting: nothing was checked or used; run the command again in a moment")
    if why == "shutting_down":
        return tr("a shutdown is in progress: Arx's gate takes codes again when it ends or is cancelled")
    if why == "pending":
        return tr("Arx's gate does not have the code of {name} yet (it is still taking the accounts' secrets): nothing "
                  "was counted against the account; try again in a few seconds. If it lasts:  sudo arx protect status",
                  name=name)
    if why == "secret_missing":
        return tr("Arx's gate does not have the code secret of {name} and something keeps it from taking it: nothing "
                  "was counted against the account. Look at  sudo arx protect status  and  journalctl -u arx-gate",
                  name=name)
    if why == "secret_absent":
        return tr("the code secret of {name} is not here (Arx's gate keeps it and it does not answer): {fix}  ·  if it "
                  "is lost:  sudo arx account recover {name}", name=name, fix=gate_fix())
    if why == "disk_away":
        return tr("Arx's state directory is not mounted: Arx's gate takes codes again as soon as it is mounted (for "
                  "example:  sudo mount -a)")
    return tr("wrong security key or code")


def _gate_auth(name: str, perm: str, action: str, ask, ask_secret, channel: str = LOCAL,
               key: str | None = None) -> tuple[str | None, dict]:
    """La autenticación de la terminal contra el gate: qué factor toca, la clave y el código o la firma. Devuelve (por
    qué no, o None; la respuesta del gate, con su pase)."""
    waits = channel == LOCAL and not config.in_service()   # una orden de la terminal espera a un gate que se reinicia
    begin = {"op": "auth_begin", "account": name, "perm": perm, "action": action, "channel": channel}
    b = _ask_gate(begin)
    if b is None and waits and wait_gate_coming(GATE_GONE_S):
        b = _ask_gate(begin)
    if not b or not b.get("ok"):
        return _gate_why(name, channel, None), {}
    run = _gate_run() if waits else ""
    pw = key if key is not None else ask_secret(tr("Security key: "))
    req = {"op": "authorize", "account": name, "key": pw, "perm": perm, "action": action, "channel": channel}
    factor = _ask_factor(b, ask)
    typed = time.monotonic()
    r = _ask_gate({**req, **factor})
    if r is None and run and wait_gate_coming(GATE_GONE_S) and _gate_run() not in ("", run):
        # se reinició mientras se tecleaba y no llegó a comprobarlo; uno que sigue siendo el mismo no recibe dos veces
        # el mismo código
        b = _ask_gate(begin)
        if not b or not b.get("ok"):
            return _gate_why(name, channel, None), {}
        if b.get("need") == "sig" or "sig" in factor or time.monotonic() - typed > CODE_AGAIN_S:
            print(tr("Arx's gate restarted before checking what you typed: your second factor, once more."),
                  file=sys.stderr, flush=True)
            factor = _ask_factor(b, ask)
        r = _ask_gate({**req, **factor})
    until = time.monotonic() + min(GATE_PENDING_S, ANNOUNCE_WAIT_S)
    while waits and r and r.get("why") == "pending" and time.monotonic() < until:   # no cuenta como fallo
        _sleep(1.0)
        r = _ask_gate({**req, **factor}) or r
    if not r or not r.get("ok"):
        return _gate_why(name, channel, r), {}
    _GATE.update(grant=r.get("grant"), account=name)
    _activate_if_pending(name)   # antes que el hash nuevo: el gate ya la tiene activa, y cada escritura parte de lo suyo
    if isinstance(r.get("rehash"), dict):
        _store_rehash(name, r["rehash"])
    return None, {**r, "key": pw}


def _ask_factor(b: dict, ask) -> dict:
    """Pide el segundo factor que dice el gate (`b`, su respuesta a auth_begin): el código o la firma de su desafío."""
    out = {}
    if b.get("need") != "sig" or b.get("code_too"):   # tmpleak4: el primer uso de una llave cuyo contador se perdió
        out["code"] = ask(tr("Authenticator code: ")).strip()
    if b.get("need") == "sig":
        ch = b.get("challenge") or {}
        out.update(sig=sign_flow({"keys": [{"blob": x} for x in b.get("keys") or []]}, str(ch.get("text") or ""), ask),
                   nonce=ch.get("nonce"))
    return out


def _store_rehash(name: str, new: dict) -> None:
    """El gate comprobó la clave y propone guardarla con el coste de scrypt de ahora: se escribe y se le anuncia. Es
    opcional (revisión O3): si no se puede escribir, se deja para otra vez; la orden sigue."""
    try:
        with config.locked("accounts"):
            d = load()
            a = d["accounts"].get(name)
            if not a or a.get("status") == "pending":   # sin activar aún (no se pudo escribir): otra vez será
                return
            a["pw"] = new
            _save(d)
            announce("accounts", [name])   # K5: con el cerrojo
    except (OSError, BaseRefused):
        return
    _record("account_rehashed", "info", tr("account {name}: security key stored again with the current scrypt cost",
                                           name=name), account=name)


def _gate_code(name: str, code: str, perm: str, channel: str, action: str = "") -> dict | None:
    """Un código (sin clave: un canal, o el primer código de una cuenta recién creada) comprobado por el gate. Devuelve
    su respuesta (con «ok» y el pase) o None si no contesta."""
    r = _ask_gate({"op": "code", "account": name, "code": str(code or "").strip(), "perm": perm, "channel": channel,
                   "action": action})
    if r and r.get("ok"):
        _GATE.update(grant=r.get("grant"), account=name)
    return r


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
                 sig=None, challenge: dict | None = None, perm: str | None = None, seen=None) -> str | None:
    """None si la cuenta, su clave y su segundo factor valen; si no, por qué. El segundo factor es siempre obligatorio:
    no existe (ni debe existir) un camino sin autenticador (0.1.1: fuera el parámetro `need_code`, que nadie usaba).
      · el código TOTP de la cuenta (lo gasta), o
      · `sig`: la firma de una de sus llaves sobre `challenge` (revisión 0.1.2, 01-H1). Para lo crítico (`perm` en
        CRITICAL), una cuenta con llaves SOLO entra con la firma: su TOTP no vale ahí.

    Revisión 0.1.2 (01-L1): un fallo de clave cuenta para la espera igual que uno de código (antes no contaba: se podía
    probar claves sin freno), y el mensaje es el mismo falle lo que falle (antes decía cuál de los dos)."""
    now, seen = _clocks(now, seen)
    wrong = tr("wrong security key or code")
    with config.locked("accounts"):
        d = load()
        a = d["accounts"].get(name)
        if not a or a.get("status") == "disabled":
            return tr("unknown or disabled account")
        settled = _settle(a, seen)
        e = _entry(a, channel)
        block = throttle.blocked(e, seen, hard=channel != LOCAL) or _mem_blocked(name, channel, seen)
        if block:   # antes de calcular nada: una cuenta en espera no gasta CPU en scrypt
            if settled:
                _persist(d)
            return _blocked_text(name, channel, block)
        stored = a.get("pw")
        with_key = sig is not None or needs_key(a, perm)
    if not verify_pw(pw, stored):   # fuera del cerrojo: scrypt tarda
        _auth_failed(name, channel, seen)
        return wrong
    if with_key:
        if not _signature_ok(name, sig, challenge, perm, now, channel, seen):
            _auth_failed(name, channel, seen, count=False)
            return wrong
    elif (why := check_code(name, code or "", now, channel=channel, seen=seen)):
        return why if why in (UNSAVED_TEXT(), USED_TEXT()) else wrong
    _rehash_if_weak(name, pw, stored)
    return None


def _auth_failed(name: str, channel: str, seen, count: bool = True) -> None:
    notes: list[tuple] = []
    if count:
        with config.locked("accounts"):
            d = load()
            a = d["accounts"].get(name)
            if a:
                notes = _note_failure(name, channel, a, seen)
                _mem_fail(name, channel, seen, _persist(d), a)
    _record("account_auth_failed", "high", tr("account {name}: failed authentication through {channel}", name=name,
                                              channel=channel), account=name, channel=channel)
    _tell(name, channel, notes)


NONCES_KEPT = 8


def _signature_ok(name: str, sig, challenge: dict | None, perm: str | None, now: float, channel: str, seen) -> bool:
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
                 and ch.get("nonce") not in [u[0] for u in used]
                 and ch.get("nonce") not in _MEM["nonces"].get(name, ()))
        if fresh:
            ok, _why, kid = check_signature(a, ch["text"], sig)
            if ok:      # S13: una llave FIDO2 cuyo contador no avanza es otra copia de ella
                box = {"sk_counters": a.get("sk_counters") if isinstance(a.get("sk_counters"), dict) else {}}
                ok = _sk_counter_ok(box, a, kid, sig, ch["text"])
                a["sk_counters"] = box["sk_counters"]
        if ok:
            a["nonces"] = (used + [[ch["nonce"], float(ch["exp"])]])[-NONCES_KEPT:]   # un desafío vale una vez
            mine = _MEM["nonces"].setdefault(name, [])
            mine.append(ch["nonce"])
            del mine[:-NONCES_KEPT]
            throttle.ok(_entry(a, channel))
            _mem_ok(name, channel)
            if a.get("status") == "pending":
                a["status"] = "active"
        else:
            notes = _note_failure(name, channel, a, seen)
        saved = _persist(d)
        if not ok:
            _mem_fail(name, channel, seen, saved, a)
    _tell(name, channel, notes)
    return ok and saved          # un desafío cuyo uso no quedó apuntado no vale: falla cerrado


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


_PRE: list[tuple] = []


class preauthorized:
    """Dentro de una sesión ya autenticada (`arx remote`: llave + código + clave de la cuenta), los comandos no vuelven a
    preguntar: `authorize` responde con esa cuenta, y solo para lo que su rol permite. 0.1.2 (01-H2): con el gate
    mandando, la sesión lleva el pase que le dio el gate y es él quien dice si esa cuenta tiene el permiso."""

    def __init__(self, name: str, grant: str | None = None):
        self.name, self.grant = name, grant

    def __enter__(self):
        _PRE.append((self.name, self.grant))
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
    palabra de siempre) o None, tras explicar por qué no. En la terminal pregunta la cuenta, su clave y su segundo
    factor. 0.1.2 (01-H2): donde corre un gate con cuentas, lo comprueba él con su foto; lo que haya en accounts.json
    en ese momento no autoriza nada."""
    import os
    state = _state_for_order()
    if state == "silent":
        print("⛔ " + gate_silent_text())
        return None
    ruled = state == "rules"
    if _PRE:
        who, grant = _PRE[-1]
        if ruled:
            r = _ask_gate({"op": "grant_check", "grant": grant, "perm": perm})
            ok = bool(r and r.get("ok") and r.get("account") == who)
        else:
            a = load()["accounts"].get(who)
            ok = bool(a and perm in perms_of(a))
        if ok:
            _record("account_authorized", "info", tr("{name} authorized: {action}", name=who, action=action),
                    account=who, perm=perm, via="session")
            return who
        print(tr("⛔ {name} has no «{perm}» permission for this", name=who, perm=perm))
        return None
    ask = ask or _input
    ask_secret = ask_secret or config.read_word
    if ruled:
        name = name or os.environ.get("ARX_ACCOUNT") or ask(tr("Arx account: ")).strip()
        why, r = _gate_auth(name, perm, action, ask, ask_secret)
        if why:
            print("⛔ " + why)
            return None
        _record("account_authorized", "info", tr("{name} authorized: {action}", name=name, action=action),
                account=name, perm=perm, factor=r.get("factor"), via="gate")
        return name
    if not exist():
        cfg = config.load_config()
        if not cfg.get("auth_word"):
            print(tr("⛔ This needs an Arx account and there is none yet: create it first:  sudo arx setup"))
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


KEY_FILES = {sshsig.SK_ED25519: "~/.ssh/id_ed25519_sk", sshsig.SK_ECDSA: "~/.ssh/id_ecdsa_sk",
             sshsig.ECDSA: "~/.ssh/id_ecdsa", sshsig.ED25519: "~/.ssh/id_ed25519"}


def _key_type(k: dict) -> str | None:
    try:
        return k.get("type") or sshsig.parse_blob(base64.b64decode(k["blob"]))["type"]
    except Exception:  # noqa: BLE001
        return None


def sign_flow(a: dict, text: str, ask=None) -> str:
    """Consigue la firma del desafío. Revisión 0.1.2 (S7, C4): el agente SSH de quien está conectado solo firma con una
    llave FIDO2 de la cuenta (cada firma pide tocarla: nadie firma por la persona sin que se entere). Con una llave de
    software no se le pide (su firma no pide tocar nada): se firma en el equipo propio y se pega la firma."""
    import os
    types = {}
    for k in keys_of(a):
        try:
            types[base64.b64decode(k["blob"])] = _key_type(k)
        except ValueError:
            continue
    hardware = any(t in sshsig.HARDWARE_TYPES for t in types.values())
    sock = os.environ.get("SSH_AUTH_SOCK")
    if sock:
        offered = sshsig.agent_keys(sock)
        for blob in offered:
            if types.get(blob) in sshsig.HARDWARE_TYPES:
                print(tr("Asking your SSH agent to sign: touch your security key when it blinks…"), flush=True)
                sig = sshsig.agent_sign(sock, blob, text.encode())
                if sig:
                    return sig
        if any(blob in types and types[blob] not in sshsig.HARDWARE_TYPES for blob in offered):
            print(tr("⚠ Your SSH agent holds this account's software key: Arx does not ask it to sign (an agent forwarded "
                     "to a server can be used by anyone with root there, without you noticing). Sign on your own "
                     "computer and paste it."))
    elif hardware:
        print(tr("(With a FIDO2 key, your SSH agent can sign for you here: connect with your agent and keep it through "
                 "sudo:  sudo --preserve-env=SSH_AUTH_SOCK arx …)"))
    path = next((KEY_FILES[t] for t in types.values() if t in sshsig.HARDWARE_TYPES), None) \
        or next((KEY_FILES[t] for t in types.values() if t in KEY_FILES), KEY_FILES[sshsig.ED25519])
    print(tr("Sign this challenge with your Arx key, on the computer that holds it (never copy the key here):"))
    print(f"\n  printf %s '{text}' | ssh-keygen -Y sign -n {sshsig.NAMESPACE} -f {path}\n")
    print(tr("Paste the signature (from -----BEGIN SSH SIGNATURE----- to -----END SSH SIGNATURE-----):"))
    return read_signature(ask)


def second_factor(name: str, a: dict | None, pw: str, perm: str, action: str, ask=None,
                  channel: str = LOCAL) -> tuple[str | None, dict]:
    """Pide el segundo factor que toca (la firma de una llave para lo crítico de una cuenta que tiene alguna; si no, el
    código) y lo comprueba con la clave: el gate si manda, este proceso si no. Devuelve (por qué no, o None; lo que se
    le pasa después al gate: su pase, o lo escrito)."""
    ask = ask or _input
    state = _state_for_order(channel)
    if state == "silent":
        return gate_silent_text(), {}
    if state == "rules":
        why, r = _gate_auth(name, perm, action, ask, None, channel, key=pw)
        return why, ({"account": name, "grant": r.get("grant")} if not why else {})
    if not a:
        return tr("unknown or disabled account"), {}
    if require_key() and perm in CRITICAL and not keys_of(a) and not (perm == "accounts"
                                                                       and _slug(action) == FIRST_KEY_ACTION):
        return nokey_text(name), {}
    if needs_key(a, perm):
        ch = challenge(name, perm, action)
        sig = sign_flow(a, ch["text"], ask)
        return authenticate(name, pw, None, channel=channel, sig=sig, challenge=ch, perm=perm), \
            {"account": name, "key": pw}
    code = ask(tr("Authenticator code: ")).strip()
    return authenticate(name, pw, code, channel=channel, perm=perm), {"account": name, "key": pw, "code": code}


# ── para la autoprotección: el gate es el único verificador (revisión 0.1.2, 01-H2) ──────────────────────────────
# Hasta la 0.1.1, todo lo que aflojaba fuera del gate leía accounts.json en el momento: root escribía ahí una cuenta
# «intruso» con su hash y su secreto TOTP y `authorize()` la daba por buena (PoC B de la auditoría). Ahora, donde corre
# el gate con cuentas en su foto, quien comprueba una credencial es él, con SU foto (la de su arranque, que solo cambia
# con un cambio autenticado), SUS contadores de códigos (un código vale una vez en total, 01-L3) y SUS fallos. Lo que
# hay aquí abajo es esa comprobación, como funciones puras sobre la foto y un estado que el gate guarda en su memoria.
PHOTO_FIELDS = ("pw", "role", "perms", "status", "keys", "seed", "invite", "invite_until", "custodian")
DOC_FIELDS = ("channels", "transfer", "claims")
GRANT_TTL_S = 120          # lo que vale un pase del gate: lo justo para la acción que lo pidió
CHALLENGES_PER_ACCOUNT = 4


def _photo_of(a: dict) -> dict:
    out = {k: a.get(k) for k in PHOTO_FIELDS if a.get(k) is not None}
    if keys_of(a):   # de cada llave, lo que decide: cuál es y si pide PIN (la etiqueta y la fecha no)
        out["keys"] = [{"id": k.get("id"), "blob": k["blob"], "pin": bool(k.get("pin"))} for k in keys_of(a)]
    else:
        out.pop("keys", None)
    return out


def snapshot(held: dict | None = None, prefer_held: bool = False, data: dict | None = None,
             secrets_data: dict | None = None, photos: dict | None = None, doc: dict | None = None) -> dict:
    """Lo que el gate guarda al arrancar: claves (hash), roles, permisos, llaves públicas, semillas e invitaciones
    (hash), los secretos TOTP y lo que decide la sucesión y los canales. Un root que edite después accounts.json no abre
    nada con eso: el gate solo adopta lo que cambia quien tiene autoridad para cambiarlo (`adopt`).

    Revisión de L3 (0.1.2): los secretos TOTP viven en el fichero del gate, que el núcleo solo le deja leer a él; en
    secrets.json solo está lo nuevo (un alta, una recuperación) hasta que el guardián lo quita al ver que el gate lo
    tiene. `held`: los que tiene el gate. Un secreto que ya no está en el disco es el que tiene el gate (no un cambio);
    uno que está y es distinto, sí es un cambio, y lo adopta quien puede (`adopt`). Al arrancar el gate
    (`prefer_held`), manda lo suyo: reescribir secrets.json y reiniciar el gate no cambia un secreto.

    G1: `data` y `secrets_data`, lo ya leído (los bytes cuya huella comprobó el gate) en vez de leer los ficheros;
    `photos` y `doc`, las cuentas tal como las tiene el gate (de un accounts.json que el anuncio no declara)."""
    if photos is None:
        d = load() if data is None else (data if isinstance(data, dict) else {})
        d.setdefault("accounts", {})
    else:
        d = {"accounts": {}}
    sec = ((config.load_secrets() if secrets_data is None else secrets_data) or {}).get("accounts_totp") or {}
    held = held if isinstance(held, dict) else {}
    accts = dict(photos) if photos is not None else \
        {n: _photo_of(a) for n, a in d["accounts"].items() if isinstance(a, dict)}
    secrets = {}
    for n in accts:
        disk, mine = sec.get(n), held.get(n)
        pick = (mine or disk) if prefer_held else (disk or mine)
        if isinstance(pick, str) and pick:
            secrets[n] = pick
    return {"accounts": accts, "secrets": secrets,
            "doc": dict(doc or {}) if photos is not None else {k: d.get(k) for k in DOC_FIELDS if d.get(k)}}


def snapshot_print(snap: dict | None) -> str | None:
    """La huella de la foto ENTERA: cada campo de cada cuenta (clave, papel, permisos, estado, llaves, semilla,
    invitación), los secretos TOTP y lo que decide la sucesión y los canales. Revisión 0.1.2 (S3): antes solo cubría
    clave, papel, permisos y llaves, y root cambiaba la semilla o volvía a poner al superadmin «invitado» con un código
    de alta suyo, reiniciaba el gate y la huella no cambiaba."""
    import json
    if not (snap or {}).get("accounts"):
        return None
    raw = json.dumps({"accounts": snap.get("accounts"), "secrets": snap.get("secrets") or {},
                      "doc": snap.get("doc") or {}}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def body_print(snap: dict | None) -> str | None:
    """La huella de las cuentas y de lo que decide la sucesión, sin los secretos (esos los tiene el gate en su fichero):
    para comparar lo que hay en accounts.json con lo que el gate tiene, desde fuera del gate."""
    import json
    if not (snap or {}).get("accounts"):
        return None
    raw = json.dumps({"accounts": snap.get("accounts"), "doc": snap.get("doc") or {}}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


GATE_STATE = "gate-auth.json"


def governs_mark() -> bool:
    """¿El gate dejó dicho en /var/lib/arx que gobierna con cuentas? (otro proceso, que nunca habló con él: el prerm)"""
    d = config.read_json(config.state_dir() / GATE_STATE, {})
    return isinstance(d, dict) and d.get("governs") is True


def new_state() -> dict:
    """El estado del verificador: el último contador TOTP de cada cuenta, sus fallos por canal, los desafíos vivos y
    los hash de clave que el propio gate propuso (migración del coste de scrypt)."""
    return {"counters": {}, "fails": {}, "challenges": {}, "rehash": {}}


def begin(snap: dict, state: dict, name: str, perm: str, action: str, now: float | None = None,
          channel: str = LOCAL) -> dict:
    """Antes de pedir nada a la persona: qué segundo factor toca. Para lo crítico de una cuenta con llaves, un desafío
    nuevo (queda apuntado: vale una vez). No dice si la cuenta existe: a una desconocida se le pide «el código».
    tmpleak4: si alguna de sus llaves está por reaprender (sk_relearn), también el código, por cualquier canal."""
    now = _now() if now is None else now
    live = state.setdefault("challenges", {})
    for n in [n for n, c in live.items() if now > float(c.get("exp") or 0)]:
        live.pop(n, None)
    a = (snap.get("accounts") or {}).get(name)
    if a and a.get("status") not in ("disabled", "invited") and needs_key(a, perm):
        ch = challenge(name, perm, action, now)
        mine = [n for n, c in live.items() if c.get("account") == name]
        for n in mine[:max(0, len(mine) - CHALLENGES_PER_ACCOUNT + 1)]:
            live.pop(n, None)
        live[ch["nonce"]] = {**ch, "action": _slug(action)}
        out = {"ok": True, "need": "sig", "challenge": {k: ch[k] for k in ("text", "nonce", "exp")},
               "keys": [k["blob"] for k in keys_of(a)]}
        relearn = state.get("sk_relearn") or {}
        if any(k.get("id") in relearn for k in keys_of(a)):   # por todos los canales (R1 de rev-tmpleak4)
            out["code_too"] = True
        return out
    return {"ok": True, "need": "code"}


# Revisión 0.1.2 de los revisores (S1): un pase de SOLO código (sin la clave) se da en tres casos y nada más, y nunca
# sirve para aflojar: lo que afloja desde un canal lo hace el guardián tras la confirmación, no ese pase.
#   · un canal (Telegram, la consola) y su subadmin ligado en la foto del gate;
#   · un equipo de `arx remote`, solo para leer o endurecer (lo sensible por ahí pide clave y segundo factor);
#   · la terminal, solo para «activate»: el primer código de una cuenta recién creada o recuperada.
CODE_ONLY_REMOTE = ("read", "operate")
_REMOTE_CHANNEL = re.compile(r"remote:[0-9a-f]{8}")


def channel_of(said) -> str:
    """El canal que nombra una petición, con la forma de uno de los que hay (la terminal, Telegram, una persona de
    Telegram «telegram:<id>», la consola o un equipo de `arx remote`); lo demás, UNKNOWN. Quién puede decir cada uno lo
    decide el gate (selfprotect.Keeper._channel)."""
    c = str(said or LOCAL)[:40]
    return c if c in (LOCAL, *CHANNELS) or _REMOTE_CHANNEL.fullmatch(c) or TG_PERSON.fullmatch(c) \
        or CONSOLE_PERSON.fullmatch(c) else UNKNOWN


def is_telegram(channel: str) -> bool:
    """¿Es un canal de Telegram (el chat privado o una persona de un grupo)?"""
    return channel == "telegram" or bool(TG_PERSON.fullmatch(str(channel)))


def _telegram_window(box: dict, seen) -> dict:
    """Los canales de Telegram de una cuenta como uno solo: sus fallos recientes, sumados; la racha y la espera, las
    mayores (los no reconocidos van aparte)."""
    total: dict = {}
    for c, e in box.items():
        if is_telegram(c) and isinstance(e, dict):
            throttle.join(total, e, seen)
    return total


def _fails_entry(box: dict, channel: str, seen) -> dict:
    """El contador de ese canal en los de una cuenta (`box`), nuevo si no lo había. Con FAILS_MAX, sobran primero los que
    no llevan ningún fallo reciente ni una espera; si aun así no cabe, el de los no reconocidos."""
    if channel not in box and len(box) >= FAILS_MAX:
        for c in [c for c, e in box.items() if not isinstance(e, dict)
                  or not (throttle.recent(e, seen) or throttle.blocked(e, seen))]:
            box.pop(c, None)
        if len(box) >= FAILS_MAX:
            channel = UNKNOWN
    e = box.get(channel) if isinstance(box.get(channel), dict) else {}
    box[channel] = e
    throttle.rebase(e, seen)
    return e


def tidy_fails(state: dict, known, seen) -> bool:
    """Los contadores de canales que no son de los de esa cuenta (`known(cuenta)`: sus canales) pasan al de los no
    reconocidos: los días, sumados (hasta el tope); la racha y la espera, la mayor. Los de sus canales no se tocan.
    True si cambió algo."""
    changed = False
    for name, box in (state.get("fails") or {}).items():
        if not isinstance(box, dict):
            continue
        keep = set(known(name)) | {LOCAL, UNKNOWN}
        for c in [c for c in box if c not in keep]:
            e, changed = box.pop(c), True
            if isinstance(e, dict):
                throttle.join(box.setdefault(UNKNOWN, {}), e, seen)
    return changed


def _code_only_allowed(snap: dict, a: dict, name: str, perm: str, channel: str) -> bool:
    if is_channel(channel):
        return ((snap.get("doc") or {}).get("channels") or {}).get(channel) == name and a.get("role") == "subadmin" \
            and a.get("status") == "active" and perm in perms_of(a) and not needs_key(a, perm)
    if _REMOTE_CHANNEL.fullmatch(channel):
        return perm in CODE_ONLY_REMOTE and a.get("status") == "active" and perm in perms_of(a)
    if channel == LOCAL:
        return perm == "activate" and a.get("status") == "pending"
    return False


def verify_request(snap: dict, state: dict, req: dict, now: float | None = None, lock=None,
                   require_key: bool = False, seen=None) -> tuple[str | None, dict]:
    """La comprobación de una credencial contra la foto. `req`: account, perm, channel, action y lo escrito (key +
    code, o key + sig + nonce; con mode «code», solo el código; con perm «self», el código de alta o la semilla).
    Devuelve (None, {factor, pw, action, …}) si vale; si no, («account» | «denied» | «used» | «challenge» | «locked» |
    «closed» | «channel», {wait}).

    El canal es el que decidió el gate (Keeper._channel). Por uno que no reconoce (UNKNOWN), un código solo no se
    comprueba («channel»): como no se mira ninguno, no es un fallo de nadie ni gasta los intentos de la cuenta.

    Lo que haya en disco en ese momento no cuenta, ni para dar ni para quitar. Hasta la 0.1.1 «el disco solo quitaba»:
    una cuenta borrada de accounts.json dejaba de valer en el acto. Eso servía para que un cambio de clave llegara al
    gate; ahora cada cambio hecho con una cuenta se le anuncia y lo adopta al momento, y lo que cambie por otro camino
    es una alarma, no una revocación: quien borre el fichero no deja al dueño sin poder gobernar Arx (01-H3).

    `lock`: el cerrojo del estado del gate (atiende a varios a la vez). scrypt se calcula FUERA de él: una
    comprobación lenta no hace esperar a las demás (revisión, O5). `require_key`: accounts.require_key en la
    configuración que el gate tiene por buena: lo crítico pide firma también a quien no tiene llave (y entonces no
    entra). `seen`: el tiempo observado del gate (_clocks), con el que van las esperas y la ventana."""
    import contextlib
    lock = lock if lock is not None else contextlib.nullcontext()
    now, seen = _clocks(now, seen)
    name = str(req.get("account") or "")[:32]
    perm = str(req.get("perm") or "")[:16]
    channel = channel_of(req.get("channel"))
    code_only = req.get("mode") == "code"
    action = _slug(str(req.get("action"))) if req.get("action") else ""

    def entry(a) -> tuple[dict, dict]:
        box = state.setdefault("fails", {}).setdefault(name, {})
        return box, _fails_entry(box, channel, seen)

    def fail(a) -> tuple[str, dict]:
        """Apunta el fallo (bajo el cerrojo)."""
        with lock:
            if a is None:
                return "denied", {"wait": 0}
            box, e = entry(a)
            if is_telegram(channel):   # M1: la racha de todos sus canales de Telegram, no la de este solo
                e["streak"] = int(_telegram_window(box, seen).get("streak") or 0)
            wait = throttle.fail(e, seen, _free_spent(box, channel, e, seen))
            if channel != LOCAL and throttle.recent(e, seen) == throttle.WINDOW_MAX:
                return "denied", {"wait": wait, "closed_now": True}
            if is_telegram(channel) and throttle.recent(_telegram_window(box, seen), seen) == throttle.WINDOW_MAX:
                return "denied", {"wait": wait, "closed_now": True}   # M1: el tope de todo Telegram, alcanzado ahora
            return "denied", {"wait": wait}

    with lock:
        a = (snap.get("accounts") or {}).get(name)
        if a is not None:
            box, e = entry(a)
            block = throttle.blocked(e, seen, hard=channel != LOCAL)
            if not block and is_telegram(channel):
                # M1: los canales de Telegram de una cuenta (su chat privado y cada persona ligada) comparten un tope:
                # ligar más ids no da más intentos
                block = throttle.blocked(_telegram_window(box, seen), seen)
            prudent = throttle.paused(state.get("prudent"), seen) if channel != LOCAL else 0
            if not block and prudent:
                # tercera revisión de L3 (T9): el gate arrancó con un estado que no se pudo comprobar (reescrito, de
                # antes o con la llave del TPM perdida sin re-sellado preparado): todo canal remoto espera lo máximo
                block = ("wait", prudent)
            if block:
                return ("closed" if block[0] == "closed" else "locked"), {"wait": block[1]}
    if code_only and channel == UNKNOWN and a is not None:
        return "channel", {"wait": 0}
    with lock:
        if perm != "self":
            if not a or a.get("status") not in ("active", "pending") \
                    or (perm not in ("accounts", "activate") and perm not in perms_of(a)):
                return "account", {}
            if (code_only and not _code_only_allowed(snap, a, name, perm, channel)) \
                    or (perm == "activate" and not code_only):
                return "account", {}
            # verificación O-N2: con accounts.require_key, una cuenta sin llave da de alta la PRIMERA con su código
            # (si no, nadie sin llave podía salir de ahí); el pase solo sirve para añadir sus propias llaves
            first_key = require_key and perm == "accounts" and action == FIRST_KEY_ACTION and not keys_of(a)
            keyed = not code_only and (req.get("sig") is not None or needs_key(a, perm)
                                       or (require_key and perm in CRITICAL and not first_key))
            if keyed and not keys_of(a):
                return "nokey", {}              # accounts.require_key: sin llave, lo crítico no entra
            ch = None
            if keyed:
                # el desafío se busca (y se gasta) ANTES de la clave: uno caducado, expulsado o desconocido no cuenta
                # como fallo de nadie (S11), y la respuesta no dice si la clave era buena
                ch = state.setdefault("challenges", {}).pop(str(req.get("nonce") or ""), None)
                if not ch or ch.get("account") != name or ch.get("perm") != perm or now > float(ch.get("exp") or 0):
                    return "challenge", {}
                if action and action != ch.get("action"):
                    return "challenge", {}      # C7: firmó otra acción que la que se pide ahora
            stored = a.get("pw")
            secret = (snap.get("secrets") or {}).get(name, "")
    # ── fuera del cerrojo: lo caro ──
    if perm == "self":   # el alta con el código de invitación, o la recuperación con la semilla: sin clave todavía
        if "invite" in req:
            typed = str(req.get("invite") or "").replace("-", "").upper()
            ok = bool(a) and a.get("status") == "invited" and now <= float(a.get("invite_until") or 0) \
                and verify_pw(typed, a.get("invite"))
            return (None, {"factor": "invite", "pw": False, "action": action}) if ok else fail(a)
        if "seed" in req:
            ent = seed_entropy(str(req.get("seed") or ""))
            ok = bool(a) and ent is not None and verify_pw(ent.hex(), a.get("seed"))
            return (None, {"factor": "seed", "pw": False, "action": action}) if ok else fail(a)
        return "account", {}
    key = str(req.get("key") or "")
    if ch is None and not secret:
        # quien comprueba no tiene el secreto del código de esta cuenta (el gate lo está tomando): no se puede
        # comprobar nada y nunca se cuenta como un fallo; antes de mirar la clave, para no decir si era buena. Una
        # cuenta que no existe contesta como siempre («account», arriba). Pasado su tope (`no_pending`), «secret_missing»
        # (quien comprueba lo dice en crítico)
        return ("secret_missing" if req.get("no_pending") else "pending"), {}
    if not code_only and not verify_pw(key, stored):
        return fail(a)
    prints = [] if code_only else [_pw_print(stored)]     # lo que demostró (verificación final N2)
    if ch is not None:
        ok, _why, kid = check_signature(a, ch["text"], req.get("sig"))
        if not ok:
            return fail(a)
        # tmpleak4 (b): el gate arrancó sin el último contador de esta llave (no se pudo guardar ni recuperar): una
        # copia con un contador intermedio entraría sin detectarse. Su primer uso pide además el código de la cuenta,
        # por cualquier canal (R1 de rev-tmpleak4: «local» lo dice la petición, y el socket es de root: cualquier root,
        # también por SSH, lo diría); el contador de esa firma queda como suelo nuevo
        relearn = kid is not None and kid in (state.get("sk_relearn") or {})
        if relearn:
            if not str(req.get("code") or "").strip():
                return "key_code", {}
            counter = totp.counter_for(str(req.get("code") or "").strip(), secret, now)
            if counter is None:
                return fail(a)
            with lock:
                counters = state.setdefault("counters", {})
                if counter <= int(counters.get(name, -1)):
                    return "used", {}
                counters[name] = counter
        with lock:
            if not _sk_counter_ok(state, a, kid, req.get("sig"), ch["text"]):
                return fail(a)
            if relearn:
                (state.get("sk_relearn") or {}).pop(kid, None)
        factor, action = "key", ch.get("action") or action
        prints += [_key_print(k["blob"]) for k in keys_of(a) if k.get("id") == kid]
    else:
        counter = totp.counter_for(str(req.get("code") or "").strip(), secret, now)
        if counter is None:
            return fail(a)
        with lock:
            counters = state.setdefault("counters", {})
            if counter <= int(counters.get(name, -1)):
                return "used", {}               # O7: un código ya usado se dice, y no cuenta como fallo
            counters[name] = counter
        factor = "totp"
    with lock:
        box, e = entry(a)
        throttle.ok(e)
        if is_telegram(channel):   # M1: un acierto acaba la racha y la espera de todos sus canales de Telegram
            for c, x in box.items():
                if is_telegram(c) and isinstance(x, dict):
                    throttle.ok(x)
    out = {"factor": factor, "pw": not code_only, "action": action, "prints": prints}
    if perm == "accounts" and factor == "totp" and require_key and action == FIRST_KEY_ACTION:
        out["first_key"] = True
    if not code_only and weak_hash(stored):
        # la migración del coste de scrypt: el gate propone el hash nuevo (la clave está aquí en claro por última
        # vez) y recuerda cuál propuso; quien llamó lo escribe y `adopt` lo acepta de esa cuenta sin más
        new = hash_pw(key)
        with lock:
            out["rehash"] = state.setdefault("rehash", {})[name] = new
    return None, out


def _sk_counter_ok(state: dict, a: dict, kid: str | None, sig, text: str) -> bool:
    """S13: una llave FIDO2 lleva un contador que avanza con cada firma; uno que no avanza es otra copia de la llave.
    Se recuerda por llave (las de software y las sincronizadas dicen 0 siempre, y eso vale)."""
    k = next((x for x in keys_of(a) if x.get("id") == kid), None)
    if not k:
        return True
    _ok, _why, info = sshsig.verify_any(sig, challenge_forms(text), k["blob"], need_uv=bool(k.get("pin")))
    count = int(info.get("counter") or 0)
    box = state.setdefault("sk_counters", {})
    last = int(box.get(kid, 0))
    if (count or last) and count <= last:
        return False
    box[kid] = count
    return True


def _succession_due(snap: dict, now: float) -> str | None:
    """Quién recibe el puesto si la petición de emergencia de la FOTO ya cumplió su plazo con sus dos admins activos."""
    c = (snap.get("doc") or {}).get("claims") or {}
    accts = snap.get("accounts") or {}

    def still(n) -> bool:
        a = accts.get(n) or {}
        return a.get("role") == "admin" and a.get("status") == "active"
    try:
        due = bool(c.get("since")) and now - float(c["since"]) >= EMERGENCY_WAIT_S
    except (TypeError, ValueError):
        due = False
    if due and still(c.get("first")) and sum(1 for n in set(c.get("by") or []) if still(n)) >= EMERGENCY_ADMINS:
        return c.get("first")
    return None


def _role_only(o: dict, w: dict) -> bool:
    return {k: v for k, v in o.items() if k != "role"} == {k: v for k, v in w.items() if k != "role"}


def adopt(snap: dict, disk: dict, actor: str | None, perm: str | None, state: dict | None = None,
          now: float | None = None, service: bool = False, targets=None, full: bool = True) -> tuple[dict, list[str]]:
    """La foto nueva tras un cambio en disco hecho por `actor` (ya comprobado por el gate, con un pase de permiso
    `perm`), y la lista de lo que NO se adopta. Cada cambio se acepta solo si esa cuenta, tal como está en la foto DE
    ANTES, tiene autoridad para hacerlo:

      · su propia entrada (clave, llaves, TOTP, semilla, de «pendiente» a «activa»), nunca su rol ni sus permisos;
      · crear, cambiar o borrar las cuentas que gestiona (`can_manage` antes y después del cambio);
      · la entrega del puesto que el superadmin le ofreció, y la sucesión de emergencia cuando la pide el guardián
        (`service`) y la foto dice que ya toca;
      · los canales, con «configure».
    Lo demás se queda como estaba en la foto: una cuenta «intruso» escrita a mano en accounts.json no entra aunque
    después se abra una ventana válida (hasta la 0.1.1, entraba con la siguiente apertura), y una borrada a mano no
    sale.

    `targets`: las cuentas que la operación dice haber tocado (quien cambia su clave declara la suya y nada más). Lo
    que cambió fuera de eso no se adopta: así un «admin intruso» escrito a mano no se cuela con el siguiente cambio
    legítimo del superadmin, que sí podría haberlo creado. `full`: el pase llevaba la clave (no solo un código de un
    canal): sin ella no se gestiona a nadie ni se cambia la propia clave, solo se pasa de «pendiente» a «activa»."""
    now = _now() if now is None else now
    old_a, new_a = snap.get("accounts") or {}, disk.get("accounts") or {}
    old_s, new_s = snap.get("secrets") or {}, disk.get("secrets") or {}
    old_doc, new_doc = snap.get("doc") or {}, disk.get("doc") or {}
    me = {**old_a[actor], "name": actor} if actor in old_a else None
    proposed = ((state or {}).get("rehash") or {})
    manage = perm == "accounts" and me is not None and full
    declared = None if targets is None else {str(t) for t in targets}
    # ── cambios de rol que no son «gestionar a otro» ──
    swap: set[str] = set()
    tr_ = old_doc.get("transfer") or {}
    giver = tr_.get("from")
    if me and manage and tr_.get("to") == actor and now <= float(tr_.get("until") or 0) \
            and (old_a.get(giver) or {}).get("role") == "superadmin" and me.get("role") == "admin" \
            and me.get("status") == "active" and (new_a.get(actor) or {}).get("role") == "superadmin" \
            and (new_a.get(giver) or {}).get("role") == "admin":
        swap = {actor, giver}
    heir = _succession_due(snap, now) if service else None
    if heir and (new_a.get(heir) or {}).get("role") == "superadmin":
        swap = {heir} | {n for n, a in old_a.items() if a.get("role") == "superadmin"
                         and (new_a.get(n) or {}).get("role") == "admin"}
    out_a, out_s, refused = {}, {}, []
    for n in sorted(set(old_a) | set(new_a)):
        o, w = old_a.get(n), new_a.get(n)
        same_secret = old_s.get(n) == new_s.get(n)
        if o == w and same_secret:
            ok = True
        elif declared is not None and n not in declared and n not in swap:
            ok = False                                       # nadie dijo haber tocado esa cuenta
        elif w is None:                                      # borrada: por quien la gestiona
            ok = manage and can_manage(me, {**o, "name": n})
        elif o is None:
            ok = manage and can_manage(me, {**w, "name": n}) and w.get("status") in ("invited", "pending", "active") \
                and (not w.get("custodian") or me.get("role") == "superadmin")
        elif n in swap and _role_only(o, w) and same_secret:
            ok = True
        elif n == actor:
            activated = same_secret and {**w, "status": None} == {**o, "status": None} \
                and (o.get("status"), w.get("status")) == ("pending", "active")
            ok = w.get("role") == o.get("role") and w.get("perms") == o.get("perms") \
                and w.get("custodian") == o.get("custodian") and (
                (perm == "accounts" and full) or perm == "self" or activated
                or (same_secret and {**w, "pw": None} == {**o, "pw": None} and w.get("pw") == proposed.get(n)))
        else:
            ok = manage and can_manage(me, {**o, "name": n}) and can_manage(me, {**w, "name": n}) \
                and (w.get("custodian") == o.get("custodian") or me.get("role") == "superadmin")
        if ok and w is None:
            continue
        if ok:
            out_a[n] = w
            if n in new_s:
                out_s[n] = new_s[n]
        else:
            refused.append(n)
            if o is not None:
                out_a[n] = o
                if n in old_s:
                    out_s[n] = old_s[n]
    # ── lo que decide la sucesión y los canales ──
    doc = dict(old_doc)
    if new_doc.get("channels") != old_doc.get("channels"):
        # ligar un canal pide «configure»; que desaparezca una ligadura (se borró su cuenta) solo quita
        if (perm == "configure" and me is not None) or _only_removed(old_doc.get("channels"), new_doc.get("channels")):
            _put(doc, "channels", new_doc.get("channels"))
        else:
            refused.append("channels")
    if new_doc.get("transfer") != old_doc.get("transfer"):
        if (manage and me.get("role") == "superadmin") or not new_doc.get("transfer"):   # ofrecerla, o que caduque
            _put(doc, "transfer", new_doc.get("transfer"))
        else:
            refused.append("transfer")
    if new_doc.get("claims") != old_doc.get("claims"):
        oc, nc = old_doc.get("claims") or {}, new_doc.get("claims") or {}
        added = set(nc.get("by") or []) - set(oc.get("by") or [])
        try:   # el plazo de 72 h empieza cuando lo pide el segundo admin, AHORA: nadie lo escribe con fecha de antes
            since_ok = nc.get("since") == oc.get("since") if oc.get("since") else (
                not nc.get("since") or (len(set(nc.get("by") or [])) >= EMERGENCY_ADMINS
                                        and abs(now - float(nc["since"])) <= 600))
        except (TypeError, ValueError):
            since_ok = False
        if not nc or (manage and me.get("role") == "admin" and me.get("status") == "active" and added <= {actor}
                      and set(oc.get("by") or []) <= set(nc.get("by") or [])
                      and nc.get("first") == (oc.get("first") or actor) and since_ok):
            _put(doc, "claims", nc or None)
        else:
            refused.append("claims")
    return {"accounts": out_a, "secrets": out_s, "doc": doc}, refused


def _put(doc: dict, key: str, value) -> None:
    if value:
        doc[key] = value
    else:
        doc.pop(key, None)


def _only_removed(old, new) -> bool:
    old, new = old or {}, new or {}
    return all(k in old and old[k] == v for k, v in new.items())


class Creds(tuple):
    """Lo que devuelve `authorize_creds`: (quién, lo escrito, código) como siempre, y en `.gate` lo que se le manda al
    gate para que lo compruebe él: su pase (si ya comprobó), la palabra (sin cuentas todavía) o lo escrito."""

    def __new__(cls, who, secret=None, code=None, gate: dict | None = None):
        self = super().__new__(cls, (who, secret, code))
        self.gate = dict(gate or {})
        return self


def authorize_creds(perm: str, action: str, ask=None, ask_secret=None, on_name=None) -> Creds | None:
    """Como `authorize`, pero devuelve además lo que hay que pasarle al gate (`.gate`). None si no se autoriza.
    `on_name(cuenta)`: lo que se dice en cuanto se sabe quién firma, antes de pedirle nada más."""
    import os
    ask = ask or _input
    ask_secret = ask_secret or config.read_word
    state = _state_for_order()
    if state == "silent":
        print("⛔ " + gate_silent_text())
        return None
    if _PRE and state == "rules":   # una sesión de `arx remote` ya autenticada: su pase, como en `authorize`
        who = authorize(perm, action)
        return Creds(who, None, None, {"grant": _PRE[-1][1]}) if who else None
    if state == "rules":
        name = os.environ.get("ARX_ACCOUNT") or ask(tr("Arx account: ")).strip()
        if on_name is not None:
            on_name(name)
        why, r = _gate_auth(name, perm, action, ask, ask_secret)
        if why:
            print("⛔ " + why)
            return None
        _record("account_authorized", "info", tr("{name} authorized: {action}", name=name, action=action),
                account=name, perm=perm, factor=r.get("factor"), via="gate")
        # verificación de c0dbcc0: para bajar de versión, la clave sigue a mano (en esta orden): el gate la vuelve a
        # comprobar y propone guardarla con el coste de scrypt que esa versión lee
        keep = r.get("key") if str(action).startswith("authorize-upgrade --to") else None
        return Creds(name, keep, None, {"grant": r.get("grant")})
    if not exist():
        cfg = config.load_config()
        if not cfg.get("auth_word"):
            print(tr("⛔ This needs an Arx account and there is none yet: create it first:  sudo arx setup"))
            return None
        w = ask_secret(tr("Authorization word: "))
        if not config.verify_word(w, cfg.get("auth_word", {})):
            print(tr("Wrong word. Nothing was done."))
            return None
        return Creds("word", w, None, {"word": w})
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
    return Creds(name, key, typed.get("code"), typed)
