"""Arx · console.auth — quién entra en la pantalla de la consola (W10, 0.1.0).

  · Un código TOTP propio de la consola (lo crea `arx console init` y se muestra una vez), con antirreplay: un
    código usado no vale otra vez. 5 fallos seguidos → nadie entra en 15 minutos.
  · Al entrar, una cookie de dispositivo: 32 bytes aleatorios; en disco solo su sha256. Caduca a las 12 h sin uso
    y a los 7 días siempre. `arx console sessions` las lista y las revoca.
  · Cada sesión tiene su token CSRF: todo POST lo lleva en una cabecera (además de SameSite=Strict y el Origin).
Todo en el directorio de la consola, 0600, a nombre de su usuario.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import secrets
import threading
import time
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from arx import config, totp

COOKIE = "arx_console"
IDLE_S = 12 * 3600
ABSOLUTE_S = 7 * 86400
MAX_FAILS = 5
LOCKOUT_S = 15 * 60
MAX_SESSIONS = 20

_lock = threading.Lock()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Auth:
    def __init__(self, base: Path, now_fn=None):
        self.base = base
        self.now = now_fn or time.time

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
        config.write_json(self._path(), d)

    def _secret(self) -> str:
        c = config.read_json(self.base / "console.json", {}) or {}
        return str(c.get("totp") or "")

    def locked_for(self) -> int:
        """Segundos que quedan de bloqueo (0 si se puede probar)."""
        left = float(self._load().get("locked_until") or 0) - self.now()
        return int(left) + 1 if left > 0 else 0

    # entrar
    def login(self, code: str, agent: str = "") -> tuple[str, str] | str:
        """(token de la cookie, token CSRF) si el código vale; si no, por qué no: «bad code», «locked» (ya bloqueado)
        o «lockout» (este intento empezó el bloqueo)."""
        with self._locked():
            d = self._load()
            now = self.now()
            if now < float(d.get("locked_until") or 0):
                return "locked"
            secret = self._secret()
            counter = totp.counter_for(str(code or "").strip(), secret, now) if secret else None
            if counter is None or counter <= int(d.get("last_counter", -1)):
                d["fails"] = int(d.get("fails") or 0) + 1
                started = d["fails"] >= MAX_FAILS
                if started:
                    d["locked_until"], d["fails"] = now + LOCKOUT_S, 0
                    d["lockouts"] = int(d.get("lockouts") or 0) + 1
                self._save(d)
                return "lockout" if started else "bad code"
            d["last_counter"], d["fails"] = counter, 0
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
            sessions = d["sessions"]
            for k in [k for k, v in sessions.items() if not self._alive(v, now)]:
                sessions.pop(k, None)
            while len(sessions) >= MAX_SESSIONS:
                sessions.pop(min(sessions, key=lambda k: sessions[k].get("last", 0)))
            sid = secrets.token_hex(4)
            sessions[_hash(token)] = {"sid": sid, "created": now, "last": now, "csrf": csrf,
                                      "agent": str(agent or "")[:120]}
            self._save(d)
            return token, csrf

    def _alive(self, s: dict, now: float) -> bool:
        return now - float(s.get("last") or 0) < IDLE_S and now - float(s.get("created") or 0) < ABSOLUTE_S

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
        return bool(given) and hmac.compare_digest(str(sess.get("csrf") or ""), str(given))

    def logout(self, token: str | None) -> None:
        if not token:
            return
        with self._locked():
            d = self._load()
            if d["sessions"].pop(_hash(token), None) is not None:
                self._save(d)

    # administrar (CLI)
    def list_sessions(self) -> list[dict]:
        now = self.now()
        return [{"sid": v.get("sid"), "created": v.get("created"), "last": v.get("last"), "agent": v.get("agent")}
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
