"""Arx · console.auth — quién entra en la pantalla de la consola (W10, 0.1.0; revisión 0.1.2, 01-M3 y 01-L6).

Hasta la 0.1.1 se entraba con UN código TOTP de 6 dígitos y un bloqueo único (5 fallos, 15 minutos para todos):
expuesta detrás de un proxy, ~40 % al año de acertar el código, y cinco códigos malos cada cuarto de hora dejaban fuera
al operador. Ahora:

  · Dos formas de entrar, las dos con dos factores, y ninguna con solo el código:
      – una PASSKEY (WebAuthn, con verificación de usuario: el PIN o la huella del autenticador). Aquí solo queda la
        mitad pública; la firma va atada a este origen y a un desafío de un solo uso;
      – la CLAVE de la consola (scrypt) + el código TOTP, para donde no hay passkeys (un navegador viejo, entrar por
        http://127.0.0.1, que WebAuthn no admite).
    Se dan de alta en el host de la consola: `arx console passkey` (un código de alta de un solo uso, 15 min) y
    `arx console password`.
  · Los fallos cuentan por DIRECCIÓN, con retroceso exponencial (arx.throttle): quien prueba desde su IP no deja fuera
    a nadie más. La forma adivinable (clave + código) tiene además un tope global de 100 fallos en 30 días (NIST SP
    800-63B §5.2.2); al llegar se cierra ESA forma, se avisa, y con una passkey se sigue entrando: una firma no se
    adivina.
  · Al entrar, una cookie de dispositivo: 32 bytes aleatorios; en disco solo su sha256. Caduca a las 12 h sin uso y a
    los 7 días siempre; detrás de un proxy con TLS (expuesta), a las 24 h siempre. `arx console sessions` las lista y
    las revoca.
  · Cada sesión tiene su token CSRF: todo POST lo lleva en una cabecera (además de SameSite=Strict y el Origin).
  · Sin sesión, la pantalla no dice cuánto bloqueo queda ni a quién (01-L6): solo qué formas de entrar hay.
Todo en el directorio de la consola, 0600, a nombre de su usuario.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import threading
import time
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from arx import config, obstime, throttle, totp, webauthn

COOKIE = "arx_console"
IDLE_S = 12 * 3600
ABSOLUTE_S = 7 * 86400
ABSOLUTE_TLS_S = 24 * 3600     # 01-M3: expuesta detrás de TLS, una sesión no vive más de un día
MAX_SESSIONS = 20
CHALLENGE_TTL_S = 120
MAX_CHALLENGES = 1024          # 0.1.2 (C2): con un tope por dirección, una sola no vacía la tabla
CHALLENGES_PER_IP = 3
BEGINS_PER_MINUTE = 10
ENROLL_TTL_S = 15 * 60
ENROLL_FAILS_PER_IP = 5
ENROLL_FAILS_MAX = 200
MAX_PASSKEYS = 8
MAX_IPS = 512
PW_MIN, PW_MAX = 12, 128

_lock = threading.Lock()
_SCRYPT = threading.BoundedSemaphore(1)   # 0.1.2 (C3): el scrypt sin autenticar, de uno en uno y fuera del cerrojo
SLOT_WAIT_S = 0.5   # rev-caza-012c (P1): lo que espera un intento por su turno; si no lo hay, «wait» (nadie se queda)
_cost = [0.3]       # lo que tarda scrypt aquí (media móvil): lo que espera también un código que no vale
_CODE = re.compile(r"[0-9]{6}")


def ip_key(ip) -> str:
    """La dirección con la que se cuentan los fallos: una IPv6 por su /64 (quien tiene una tiene billones), una IPv4
    entera. Revisión 0.1.2 (S12)."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return str(ip)[:45]
    if a.version == 6:
        if a.ipv4_mapped:
            return str(a.ipv4_mapped)
        return str(ipaddress.ip_network(f"{a}/64", strict=False))
    return str(a)


PERSON_RE = re.compile(r"[a-z][a-z0-9_.-]{1,31}")   # 0.1.3 (F5): a person of the console, as «console:<name>» binds it


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Auth:
    def __init__(self, base: Path, now_fn=None, behind_tls: bool = False):
        self.base = base
        self.now = now_fn or time.time
        self._now_fn, self._own = now_fn, None
        self.behind_tls = behind_tls
        self._challenges: dict[str, dict] = {}     # desafíos vivos: solo en la memoria del proceso de la pantalla
        # 0.1.2: el último código usado y los fallos, también en memoria. Si el disco no acepta nada (lleno), el mismo
        # código no vale dos veces y quien prueba sigue esperando: lo que impide repetir o adivinar falla cerrado
        self._mem: dict = {"counter": -1, "ip": {}, "pw": {}, "brake": {}}
        self._begins: dict[str, list] = {}

    @contextlib.contextmanager
    def _locked(self):
        """Entre hilos y entre PROCESOS: `arx console sessions --revoke` y `code --reset` corren en otro; sin esto, el
        servidor podía reescribir su copia vieja y devolver a la vida una sesión revocada."""
        with _lock:
            if fcntl is None:
                yield
                return
            fd = os.open(self.base / ".console-auth.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                yield
            finally:
                os.close(fd)

    # estado
    def _path(self) -> Path:
        return self.base / "console-auth.json"

    def _load(self) -> dict:
        d = config.read_json(self._path(), {}) or {}
        d.setdefault("sessions", {})
        return d

    def _save(self, d: dict) -> None:
        if self._now_fn is None:
            self.seen()                      # si nadie lo miró aún, la base que ya hubiera en el fichero
            d["clock"] = self._own.kept()
        config.write_json(self._path(), d)

    def seen(self):
        """El tiempo observado con el que van las esperas y la ventana de fallos (arx.throttle): un cambio de hora no lo
        mueve. La consola guarda su propia base en su fichero: puede estar en un host sin guardián que lleve la cuenta."""
        if self._now_fn is not None:
            return self._now_fn()
        if self._own is None:
            self._own = obstime.Own(self._load().get("clock"))
        return self._own.now()

    def _conf(self) -> dict:
        c = config.read_json(self.base / "console.json", {}) or {}
        return c if isinstance(c, dict) else {}

    def _save_conf(self, c: dict) -> None:
        config.write_json(self.base / "console.json", c)
        with contextlib.suppress(OSError):
            os.chmod(self.base / "console.json", 0o600)

    def _secret(self) -> str:
        return str(self._conf().get("totp") or "")

    def passkeys(self) -> list[dict]:
        return [k for k in self._conf().get("passkeys") or [] if isinstance(k, dict) and k.get("id") and k.get("public")]

    def methods(self) -> dict:
        """Qué formas de entrar están dadas de alta (lo único que la pantalla dice sin sesión)."""
        c = self._conf()
        return {"passkey": bool(self.passkeys()), "password": bool(isinstance(c.get("password"), dict) and c.get("totp"))}

    # ── fallos: por dirección, con retroceso; la clave, además, con tope global ──
    @staticmethod
    def _ip_entry(d: dict, ip: str, seen) -> dict:
        box = d.setdefault("throttle", {}).setdefault("ip", {})
        e = box.get(ip)
        if not isinstance(e, dict):
            if len(box) >= MAX_IPS:          # acotado: se olvida la dirección a la que menos le queda por esperar
                box.pop(min(box, key=lambda k: (throttle.paused(box[k], seen), throttle.recent(box[k], seen))), None)
            e = box[ip] = {}
        return e

    def wait_for(self, ip: str) -> int:
        """Segundos que esa dirección tiene que esperar (0: puede probar). Lo suyo, no lo de los demás."""
        d = self._load()
        e = ((d.get("throttle") or {}).get("ip") or {}).get(ip_key(ip))
        block = throttle.blocked(e, self.seen()) if isinstance(e, dict) else None
        return block[1] if block else 0

    def password_closed(self) -> bool:
        e = (self._load().get("throttle") or {}).get("pw")
        return isinstance(e, dict) and throttle.recent(e, self.seen()) >= throttle.WINDOW_MAX

    def _settle(self, d: dict, seen) -> bool:
        """Lo anotado, en el tiempo de ahora (throttle.rebase): en el fichero y en memoria. True si hay que guardar `d`."""
        t = d.get("throttle") if isinstance(d.get("throttle"), dict) else {}
        if isinstance(t.get("brake"), (int, float)):     # antes, una hora de pared suelta
            t["brake"] = {"e": throttle.NOWHERE, "until": t["brake"]}
        for e in (*self._mem["ip"].values(), self._mem["pw"], self._mem["brake"]):
            throttle.rebase(e, seen)
        box = t.get("ip") if isinstance(t.get("ip"), dict) else {}
        return any([throttle.rebase(e, seen) for e in (*box.values(), t.get("pw"), t.get("brake")) if isinstance(e, dict)])

    def _fail(self, d: dict, ip: str, password: bool, local: bool = False) -> str:
        """Apunta el fallo. Devuelve «closed_now» si con este la clave llega a su tope (para avisar UNA vez); si no,
        «bad». `local`: por el túnel SSH (127.0.0.1, sin proxy delante): no cuenta para el tope global (S12)."""
        seen = self.seen()
        self._settle(d, seen)
        throttle.fail(self._ip_entry(d, ip, seen), seen)
        out = "bad"
        password = password and not local
        if password:
            pw = d.setdefault("throttle", {}).setdefault("pw", {})
            throttle.fail(pw, seen)
            pw.update(streak=0, until=0)        # de la entrada global solo cuenta el tope de 30 días: la espera es por IP
            if throttle.recent(pw, seen) >= throttle.WINDOW_MAX:
                # revisión S12: llegado el tope, se FRENA (un intento cada 15 min desde fuera), no se cierra del todo
                d["throttle"]["brake"] = throttle.pause(seen, "pw")
                self._mem["brake"] = throttle.pause(seen, "pw")
        if self._save_quiet(d):                 # en disco: manda el disco
            self._mem["ip"].pop(ip, None)
            if password:
                self._mem["pw"].clear()
                if throttle.recent(pw, seen) == throttle.WINDOW_MAX:
                    out = "closed_now"
            return out
        mem = self._mem["ip"]                   # el disco no lo aceptó: se recuerda aquí y la espera sigue
        if ip not in mem and len(mem) >= MAX_IPS:
            mem.pop(next(iter(mem)))
        throttle.fail(mem.setdefault(ip, {}), seen)
        if password:
            throttle.fail(self._mem["pw"], seen)
            self._mem["pw"].update(streak=0, until=0)
            if max(throttle.recent(pw, seen), throttle.recent(self._mem["pw"], seen)) == throttle.WINDOW_MAX:
                out = "closed_now"
        return out

    def _save_quiet(self, d: dict) -> bool:
        try:
            self._save(d)
            return True
        except OSError:
            return False

    def _gate(self, d: dict, ip: str, password: bool, local: bool = False) -> str | None:
        seen = self.seen()
        if self._settle(d, seen):
            self._save_quiet(d)          # una vez: guardado, lo que falte de una espera sigue contando desde aquí
        t = d.get("throttle") or {}
        if throttle.blocked((t.get("ip") or {}).get(ip), seen) or throttle.blocked(self._mem["ip"].get(ip), seen):
            return "wait"
        if password and not local and max(throttle.recent(t.get("pw"), seen),
                                          throttle.recent(self._mem["pw"], seen)) >= throttle.WINDOW_MAX \
                and max(throttle.paused(t.get("brake"), seen), throttle.paused(self._mem["brake"], seen)):
            return "closed"
        return None

    # ── sesiones ──
    def _open(self, d: dict, ip: str, agent: str, now: float, how: str, tls: bool = False,
              person: str | None = None) -> tuple[str, str] | str:
        e = ((d.get("throttle") or {}).get("ip") or {}).get(ip)
        if isinstance(e, dict):
            throttle.ok(e)
        self._mem["ip"].pop(ip, None)
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        sessions = d["sessions"]
        for k in [k for k, v in sessions.items() if not self._alive(v, now)]:
            sessions.pop(k, None)
        while len(sessions) >= MAX_SESSIONS:
            sessions.pop(min(sessions, key=lambda k: sessions[k].get("last", 0)))
        sessions[_hash(token)] = {"sid": secrets.token_hex(4), "created": now, "last": now, "csrf": csrf,
                                  "agent": str(agent or "")[:120], "how": how, "ip": str(ip)[:45],
                                  "tls": bool(tls or self.behind_tls),
                                  **({"person": person} if person and PERSON_RE.fullmatch(person) else {})}
        if not self._save_quiet(d):   # ni el código gastado ni la sesión quedaron apuntados: no se entra
            return "store"
        return token, csrf

    def _alive(self, s: dict, now: float) -> bool:
        absolute = ABSOLUTE_TLS_S if (self.behind_tls or s.get("tls")) else ABSOLUTE_S
        return now - float(s.get("last") or 0) < IDLE_S and now - float(s.get("created") or 0) < absolute

    def session(self, token: str | None, touch: bool = True) -> dict | None:
        """La sesión de esa cookie, si vive."""
        if not token or len(token) > 200:
            return None
        with self._locked():
            d = self._load()
            s = d["sessions"].get(_hash(token))
            now = self.now()
            if not s or not self._alive(s, now):
                return None
            if touch and now - float(s.get("last") or 0) > 60:
                s["last"] = now
                self._save(d)
            return dict(s)

    def csrf_ok(self, sess: dict, given: str | None) -> bool:
        return isinstance(given, str) and given.isascii() and bool(given) \
            and hmac.compare_digest(str(sess.get("csrf") or ""), given)

    def logout(self, token: str | None) -> None:
        if not token:
            return
        with self._locked():
            d = self._load()
            if d["sessions"].pop(_hash(token), None) is not None:
                self._save(d)

    # ── entrar con la clave y el código ──
    def login_password(self, password: str, code: str, ip: str = "local", agent: str = "", local: bool = False,
                       tls: bool = False) -> tuple[str, str] | str:
        """(cookie, CSRF) si la clave de la consola Y el código valen; si no: «bad» (lo que sea que falló), «wait» (esa
        dirección está en espera), «closed» (demasiados fallos en 30 días: desde fuera, un intento cada 15 min), «store»
        (no se pudo apuntar) o «setup» (esta consola aún no tiene clave).

        Revisión 0.1.2 (C1, C3): primero la forma (un código que no son 6 dígitos ASCII es un fallo y no cuesta
        scrypt), después el código (barato) y solo si vale la clave: scrypt, fuera del cerrojo de la consola y de uno en
        uno. Antes se calculaba scrypt (128 MiB, ~0,3 s) para cualquier intento y con el cerrojo tomado: congelaba
        también a quien ya estaba dentro."""
        from arx import accounts
        ip = ip_key(ip)
        code = code if isinstance(code, str) else ""
        password = password if isinstance(password, str) else ""
        with self._locked():
            d, c, now = self._load(), self._conf(), self.now()
            if not (isinstance(c.get("password"), dict) and c.get("totp")):
                return "setup"
            gate = self._gate(d, ip, True, local)
            if gate:
                return gate
            if not _CODE.fullmatch(code.strip()) or not 1 <= len(password) <= PW_MAX:
                return self._fail(d, ip, True, local)
            counter = totp.counter_for(code.strip(), str(c.get("totp")), now)
            code_ok = counter is not None and counter > max(int(d.get("last_counter", -1)), self._mem["counter"])
            stored = c.get("password")
        # rev-caza-012c (P1): con el código bueno o con uno que no vale, el mismo turno (de uno en uno; si no está libre
        # en SLOT_WAIT_S, «wait», sin ningún hilo esperando) y el mismo tiempo: con el bueno, lo que tarde scrypt; con el
        # otro, lo que viene tardando scrypt aquí (_cost), sin calcularlo
        if not _SCRYPT.acquire(timeout=SLOT_WAIT_S):
            return "wait"
        try:
            if code_ok:
                t0 = time.monotonic()
                try:
                    ok_pw = accounts.verify_pw(password, stored)
                except Exception:  # noqa: BLE001 - lo que no se pudo comprobar es un fallo
                    ok_pw = False
                _cost[0] = 0.8 * _cost[0] + 0.2 * min(5.0, time.monotonic() - t0)
            else:
                time.sleep(_cost[0])
                ok_pw = False
        finally:
            _SCRYPT.release()
        with self._locked():
            d, now = self._load(), self.now()
            # el código solo se gasta si la clave también vale: un código bueno con una clave mala no deja fuera al dueño
            if not code_ok or not ok_pw or counter <= max(int(d.get("last_counter", -1)), self._mem["counter"]):
                return self._fail(d, ip, True, local)
            d["last_counter"] = counter
            self._mem["counter"] = counter      # gastado en este proceso, se pueda apuntar en disco o no
            return self._open(d, ip, agent, now, "password", tls)

    # ── entrar con una passkey ──
    def _challenge(self, kind: str, ip: str, extra: dict | None = None) -> bytes | None:
        """Un desafío de un solo uso para esa dirección. Revisión 0.1.2 (C2): cada dirección tiene como mucho
        CHALLENGES_PER_IP vivos y, al pedir uno más, se desaloja el más viejo DE ELLA (antes, 64 en total: una sola
        dirección vaciaba la tabla en 25 ms y el fallo de la persona legítima se le apuntaba a ella)."""
        now = self.now()
        for k in [k for k, v in self._challenges.items() if v["exp"] <= now]:
            self._challenges.pop(k, None)
        mine = sorted((v["exp"], k) for k, v in self._challenges.items() if v["ip"] == ip)
        for _exp, k in mine[:max(0, len(mine) - CHALLENGES_PER_IP + 1)]:
            self._challenges.pop(k, None)
        if len(self._challenges) >= MAX_CHALLENGES:
            return None     # verificación S-N8: llena, se espera; desalojar a otros dejaba sin passkeys a la consola
        raw = secrets.token_bytes(32)
        self._challenges[webauthn.b64u(raw)] = {"kind": kind, "ip": ip, "exp": now + CHALLENGE_TTL_S, **(extra or {})}
        return raw

    def _begin_allowed(self, ip: str, now: float) -> bool:
        """Como mucho BEGINS_PER_MINUTE desafíos por dirección y minuto."""
        recent = [t for t in self._begins.get(ip, []) if now - t < 60]
        if len(recent) >= BEGINS_PER_MINUTE:
            self._begins[ip] = recent
            return False
        self._begins[ip] = recent + [now]
        if len(self._begins) > MAX_IPS:
            self._begins.pop(next(iter(self._begins)))
        return True

    def _take(self, client_data_b64, kind: str, ip: str) -> tuple[bytes, dict] | None:
        """El desafío que firma esa respuesta, si es de los nuestros, de esa dirección, de ese tipo y sigue vivo. Se
        gasta aquí: valga o no la firma, no vale otra vez."""
        import json
        try:
            c = json.loads(webauthn.unb64u(client_data_b64).decode("utf-8"))
            key = c.get("challenge") if isinstance(c, dict) else None
        except (webauthn.Bad, ValueError, UnicodeDecodeError, TypeError):
            return None
        st = self._challenges.pop(key, None) if isinstance(key, str) else None
        if not st or st["kind"] != kind or st["ip"] != ip or st["exp"] <= self.now():
            return None
        return webauthn.unb64u(key), st

    def begin(self, ip: str, rp_id: str) -> dict | str:
        """Las opciones de `navigator.credentials.get()` para esa dirección, o «wait» / «setup» / «other_name» (hay
        passkeys, pero de otro nombre: se abrió la consola por otro)."""
        ip = ip_key(ip)
        with self._locked():
            d, now = self._load(), self.now()
            gate = self._gate(d, ip, False)
            if gate:
                return gate
            mine = [k for k in self.passkeys() if k.get("rp") == rp_id]
            if not mine:
                return "other_name" if self.passkeys() else "setup"
            if not self._begin_allowed(ip, now):
                return "wait"
            raw = self._challenge("get", ip)
            if raw is None:
                return "wait"
            return {"challenge": webauthn.b64u(raw), "rpId": rp_id, "timeout": CHALLENGE_TTL_S * 1000,
                    "userVerification": "required", "allow": [k["id"] for k in mine]}

    def passkey_names(self) -> list[str]:
        return sorted({str(k.get("rp")) for k in self.passkeys()})

    def login_passkey(self, body: dict, ip: str, agent: str, origins, rp_id: str, tls: bool = False) -> tuple[str, str] | str:
        ip = ip_key(ip)
        with self._locked():
            d, c, now = self._load(), self._conf(), self.now()
            gate = self._gate(d, ip, False)
            if gate:
                return gate
            got = self._take(body.get("clientDataJSON"), "get", ip)
            if got is None:
                return "challenge"      # C2: uno caducado, desalojado o que no dimos no es un fallo de quien lo trae
            cred = next((k for k in self.passkeys() if k.get("id") == body.get("id") and k.get("rp") == rp_id), None)
            try:
                if cred is None:
                    raise webauthn.Bad("credential")
                out = webauthn.verify_assertion(cred, webauthn.unb64u(body.get("clientDataJSON")),
                                                webauthn.unb64u(body.get("authenticatorData")),
                                                webauthn.unb64u(body.get("signature")), got[0], origins, rp_id)
            except webauthn.Bad as e:
                self._fail(d, ip, False)
                return "cloned" if str(e) == "cloned" else "bad"
            for k in c.get("passkeys") or []:
                if isinstance(k, dict) and k.get("id") == cred["id"]:
                    k["sign_count"], k["used"] = out["sign_count"], now
            try:   # el contador de la llave (lo que delata una copia) tiene que quedar apuntado
                self._save_conf(c)
            except OSError:
                return "store"
            return self._open(d, ip, agent, now, "passkey", tls, person=cred.get("person"))

    # ── dar de alta: la clave (en la terminal) y una passkey (con un código de alta de un solo uso) ──
    def set_password(self, password: str) -> str | None:
        """Guarda la clave de la consola (scrypt). Devuelve por qué no, o None."""
        from arx import accounts
        pw = str(password or "")
        if not PW_MIN <= len(pw) <= PW_MAX or len(set(pw.lower())) < 4:
            return "weak"
        with self._locked():
            c = self._conf()
            c["password"] = accounts.hash_pw(pw)
            self._save_conf(c)
            d = self._load()
            (d.get("throttle") or {}).pop("pw", None)      # clave nueva: el tope de fallos empieza de cero
            (d.get("throttle") or {}).pop("brake", None)
            self._mem.update(pw={}, brake={})
            self._save(d)
        return None

    def enroll_code(self, person: str | None = None) -> str:
        """Un código de alta de un solo uso (15 min) para dar de alta UNA passkey desde el navegador. Lo crea
        `arx console passkey` en el host de la consola; aquí solo queda su hash. 0.1.3 (F5): con `person`, la passkey
        es de esa persona (`arx console person add`): lo que haga desde la consola va con su nombre, y el servidor lo
        decide con la cuenta de Arx ligada a «console:<nombre>»."""
        if person is not None and not PERSON_RE.fullmatch(person):
            raise ValueError("person")
        code = "-".join(secrets.token_hex(2).upper() for _ in range(4))
        with self._locked():
            c = self._conf()
            c["enroll"] = {"hash": _hash(code.replace("-", "")), "until": self.now() + ENROLL_TTL_S, "fails": 0,
                           **({"person": person} if person else {})}
            self._save_conf(c)
        return code

    def _enroll_ok(self, c: dict, code, ip: str = "") -> bool:
        e = c.get("enroll")
        typed = str(code or "").replace("-", "").replace(" ", "").upper()
        if not isinstance(e, dict):
            return False
        by = e.get("fails_by") if isinstance(e.get("fails_by"), dict) else {}
        return bool(self.now() < float(e.get("until") or 0) and int(e.get("fails") or 0) < ENROLL_FAILS_MAX
                    and int(by.get(ip) or 0) < ENROLL_FAILS_PER_IP
                    and hmac.compare_digest(str(e.get("hash") or ""), _hash(typed)))

    def _enroll_fail(self, c: dict, d: dict, ip: str) -> str:
        if isinstance(c.get("enroll"), dict):
            # verificación S-N8: cinco por dirección (antes, cinco desde cualquiera y el código moría para todos); el
            # código tiene 64 bits, así que el tope total solo acota
            e = c["enroll"]
            e["fails"] = int(e.get("fails") or 0) + 1
            by = e.get("fails_by") if isinstance(e.get("fails_by"), dict) else {}
            by[ip] = int(by.get(ip) or 0) + 1
            if len(by) > MAX_IPS:
                by.pop(next(iter(by)))
            e["fails_by"] = by
            self._save_conf(c)
        self._fail(d, ip, False)
        return "bad"

    def enroll_begin(self, code, ip: str, rp_id: str) -> dict | str:
        """Las opciones de `navigator.credentials.create()`, si el código de alta vale."""
        ip = ip_key(ip)
        with self._locked():
            d, c = self._load(), self._conf()
            gate = self._gate(d, ip, False)
            if gate:
                return gate
            if not self._enroll_ok(c, code, ip):
                return self._enroll_fail(c, d, ip)
            if len(self.passkeys()) >= MAX_PASSKEYS:
                return "full"
            raw = self._challenge("create", ip)
            if raw is None:
                return "wait"
            return {"challenge": webauthn.b64u(raw), "rp": {"id": rp_id, "name": "Arx console"},
                    "user": {"id": webauthn.b64u(hashlib.sha256(b"arx-console|" + rp_id.encode()).digest()[:16]),
                             "name": "arx-console", "displayName": "Arx console"},
                    "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
                    "timeout": CHALLENGE_TTL_S * 1000, "attestation": "none",
                    "authenticatorSelection": {"userVerification": "required", "residentKey": "preferred"},
                    "exclude": [k["id"] for k in self.passkeys() if k.get("rp") == rp_id]}

    def enroll_finish(self, code, body: dict, ip: str, agent: str, origins, rp_id: str,
                      tls: bool = False) -> tuple[str, str] | str:
        """Guarda la passkey (su mitad pública), gasta el código de alta y abre sesión."""
        ip = ip_key(ip)
        with self._locked():
            d, c, now = self._load(), self._conf(), self.now()
            gate = self._gate(d, ip, False)
            if gate:
                return gate
            if not self._enroll_ok(c, code, ip):
                return self._enroll_fail(c, d, ip)
            got = self._take(body.get("clientDataJSON"), "create", ip)
            if got is None:
                return "challenge"      # C2: ni cuenta como fallo ni gasta el código de alta
            try:
                cred = webauthn.verify_registration(webauthn.unb64u(body.get("clientDataJSON")),
                                                    webauthn.unb64u(body.get("attestationObject")), got[0], origins, rp_id)
            except webauthn.Bad:
                return self._enroll_fail(c, d, ip)
            keys = [k for k in c.get("passkeys") or [] if isinstance(k, dict) and k.get("id") != cred["id"]]
            if len(keys) >= MAX_PASSKEYS:
                return "full"
            label = " ".join(str(body.get("label") or "").split())[:40]
            person = (c.get("enroll") or {}).get("person")
            keys.append({"id": cred["id"], "alg": cred["alg"], "public": cred["public"], "sign_count": cred["sign_count"],
                         "rp": rp_id, "label": label, "added": now, **({"person": person} if person else {})})
            c["passkeys"] = keys
            c.pop("enroll", None)                       # un código de alta, una passkey
            self._save_conf(c)
            return self._open(d, ip, agent, now, "passkey", tls, person=person)

    def persons(self) -> list[str]:
        """0.1.3 (F5): the persons of the console: each one has at least one passkey of their own (an authenticator with
        user verification: never a person without one)."""
        return sorted({str(k["person"]) for k in self.passkeys() if k.get("person")})

    def remove_person(self, name: str) -> int:
        """Their passkeys and their sessions go; returns how many passkeys."""
        with self._locked():
            c, d = self._conf(), self._load()
            keys = [k for k in c.get("passkeys") or [] if isinstance(k, dict)]
            gone = [k for k in keys if k.get("person") == name]
            c["passkeys"] = [k for k in keys if k.get("person") != name]
            d["sessions"] = {t: s for t, s in (d.get("sessions") or {}).items() if s.get("person") != name}
            self._save_conf(c)
            self._save(d)
        return len(gone)

    def remove_passkey(self, index: int) -> bool:
        with self._locked():
            c = self._conf()
            keys = [k for k in c.get("passkeys") or [] if isinstance(k, dict)]
            if not 0 <= index < len(keys):
                return False
            keys.pop(index)
            c["passkeys"] = keys
            self._save_conf(c)
            return True

    # administrar (CLI)
    def list_sessions(self) -> list[dict]:
        now = self.now()
        return [{"sid": v.get("sid"), "created": v.get("created"), "last": v.get("last"), "agent": v.get("agent"),
                 "how": v.get("how")}
                for v in self._load()["sessions"].values() if self._alive(v, now)]

    def revoke(self, sid: str | None = None) -> int:
        """Revoca una sesión por su id, o todas (sid None)."""
        with self._locked():
            d = self._load()
            keep = {k: v for k, v in d["sessions"].items() if sid is not None and v.get("sid") != sid}
            n = len(d["sessions"]) - len(keep)
            d["sessions"] = keep
            self._save(d)
            return n
