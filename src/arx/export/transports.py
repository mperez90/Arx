"""Arx · export.transports — cómo sale cada evento: fichero, syslog (UDP/TCP/TLS), HTTPS y correo.

Reglas de todos:
  · Nada sigue un enlace que no sea de fiar ni una redirección HTTP (una URL de webhook que redirige a http:// o a otro
    host no se sigue: se dice).
  · HTTPS y TLS verifican el certificado (CA del sistema o la indicada) y, si se fija, también su huella.
  · Dos clases de fallo: `Transient` (se reintenta con espera creciente, el cursor no avanza: nada se pierde) y
    `Permanent` (ese evento no se puede entregar nunca así: se cuenta como descartado y se sigue con el siguiente, para
    que un 400 no atasque el destino para siempre).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import os
import select
import socket
import ssl
import stat
import time
import urllib.parse
import urllib.request

from arx import redact
from arx.i18n import tr
from arx import __version__
from arx.modules import safepath

TIMEOUT_S = 10.0
MAX_RESPONSE = 64 * 1024
NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class Transient(Exception):
    """Se puede reintentar (red, 5xx, 429). `retry_after` en segundos si el destino lo pidió."""

    def __init__(self, msg: str, retry_after: float | None = None):
        super().__init__(msg)
        self.retry_after = retry_after


class Permanent(Exception):
    """Así no va a funcionar nunca (4xx, configuración imposible)."""


def _short(e: BaseException) -> str:
    return redact.cut(f"{type(e).__name__}: {e}", 200)


def _write_check(path: str, fd: int) -> None:
    """Se escribe por descriptor: la barrera de los directorios de Arx (config.write_check), aquí."""
    from arx import config
    config.write_check(path, fd)


# ── fichero JSON Lines ───────────────────────────────────────────────────────
class JsonFile:
    """JSON Lines en un fichero propio (para Wazuh `localfile`, Filebeat, Vector, Fluent Bit…), 0640 root:adm.

    Rota por tamaño (`.1` … `.N`); si un logrotate externo lo mueve, se nota por el inodo y se reabre. El directorio se
    abre sin seguir enlaces que un usuario pudiera poner (safepath)."""

    def __init__(self, path: str, max_bytes: int = 50 * 1024 * 1024, keep: int = 5, group: str = "adm"):
        self.path = path
        self.max_bytes = max(1024 * 1024, int(max_bytes))
        self.keep = max(1, min(50, int(keep)))
        self.group = group
        self.fd: int | None = None
        self.ino: int | None = None

    def _gid(self) -> int:
        try:
            import grp
            return grp.getgrnam(self.group).gr_gid
        except (KeyError, ImportError):
            return 0

    def _ensure_dir(self) -> None:
        d = os.path.dirname(self.path)
        if os.path.isdir(d):
            return
        os.makedirs(d, mode=0o750, exist_ok=True)
        if os.geteuid() == 0:
            os.chown(d, 0, self._gid())

    def _open(self) -> None:
        self.close()
        self._ensure_dir()
        hit = safepath.open_parent(self.path)
        if hit is None:
            raise Permanent(f"unsafe path (goes through a link someone else controls): {self.path}")
        dfd, name = hit
        try:
            _write_check(self.path, dfd)
        except OSError as e:
            os.close(dfd)
            raise Transient(_short(e)) from e
        dst = os.fstat(dfd)
        if os.geteuid() == 0 and (dst.st_uid != 0 or dst.st_mode & 0o022):
            os.close(dfd)
            raise Permanent(f"the directory of {self.path} must be root's and not writable by others")
        try:
            fd = os.open(name, os.O_WRONLY | os.O_APPEND | os.O_CREAT | NOFOLLOW | CLOEXEC | os.O_NONBLOCK, 0o640,
                         dir_fd=dfd)
        except OSError as e:
            raise Permanent(_short(e)) from e
        finally:
            os.close(dfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (os.geteuid() == 0 and st.st_uid != 0):
            os.close(fd)
            raise Permanent(f"not a regular file owned by root: {self.path}")
        if os.geteuid() == 0 and (st.st_gid != self._gid() or st.st_mode & 0o777 != 0o640):
            os.fchown(fd, 0, self._gid())
            os.fchmod(fd, 0o640)
        self.fd, self.ino = fd, st.st_ino

    def _rotate(self) -> None:
        self.close()
        for i in range(self.keep - 1, 0, -1):
            try:
                os.replace(f"{self.path}.{i}", f"{self.path}.{i + 1}")
            except FileNotFoundError:
                pass
        try:
            os.replace(self.path, f"{self.path}.1")
        except FileNotFoundError:
            pass

    def write(self, lines: list[bytes]) -> None:
        try:
            if self.fd is None:
                self._open()
            try:
                cur = os.stat(self.path, follow_symlinks=False).st_ino
            except FileNotFoundError:
                cur = None
            if cur != self.ino:                      # logrotate (o alguien) lo movió: se reabre
                self._open()
            if os.fstat(self.fd).st_size >= self.max_bytes:
                self._rotate()
                self._open()
            _write_check(self.path, self.fd)   # lo abierto sigue en el directorio de este arranque
            os.write(self.fd, b"".join(lines))
        except Permanent:
            raise
        except OSError as e:
            self.close()
            raise Transient(_short(e)) from e

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
        self.fd = None


# ── syslog ───────────────────────────────────────────────────────────────────
def tls_context(ca: str | None = None, cert: str | None = None, key: str | None = None,
                pin: str | None = None) -> ssl.SSLContext:
    """Con `pin` y sin `ca`, la confianza es ESE certificado (vale uno autofirmado): sin CA ni nombre, y el pin se
    comprueba antes de enviar un byte, como el testigo. Con `ca`, la cadena y el nombre; con los dos, las dos cosas."""
    if pin and not ca:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE   # la confianza es el pin, que _check_pin exige antes de enviar nada
    else:
        ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def _check_pin(sock, pin: str | None) -> None:
    if not pin:
        return
    der = sock.getpeercert(binary_form=True) or b""
    want = str(pin).replace(":", "").strip().lower()
    if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), want):
        raise Permanent("the server certificate is not the pinned one")


class Syslog:
    """Un receptor syslog. UDP: un datagrama por mensaje (RFC 5426). TCP y TLS: conexión que se mantiene, con
    «octet counting» (RFC 6587/5425: `LONGITUD SP MENSAJE`) o, si el receptor lo pide, un salto de línea al final."""

    def __init__(self, host: str, port: int | None = None, transport: str = "udp", framing: str = "octet",
                 ca: str | None = None, cert: str | None = None, key: str | None = None, pin: str | None = None,
                 server_name: str | None = None):
        if transport not in ("udp", "tcp", "tls"):
            raise Permanent(f"unknown syslog transport: {transport}")
        self.host = host
        self.port = int(port or (6514 if transport == "tls" else 514))
        self.transport = transport
        self.framing = framing if framing in ("octet", "lf") else "octet"
        self.ca, self.cert, self.key, self.pin = ca, cert, key, pin
        self.server_name = server_name or host
        self.sock = None

    def _connect(self):
        try:
            if self.transport == "udp":
                infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)
                fam, typ, proto, _c, addr = infos[0]
                s = socket.socket(fam, typ, proto)
                s.settimeout(TIMEOUT_S)
                s.connect(addr)
                return s
            s = socket.create_connection((self.host, self.port), timeout=TIMEOUT_S)
            if self.transport == "tls":
                try:
                    s = tls_context(self.ca, self.cert, self.key, self.pin).wrap_socket(
                        s, server_hostname=self.server_name)
                    _check_pin(s, self.pin)
                except ssl.SSLCertVerificationError as e:
                    s.close()
                    raise Permanent(_short(e)) from e
                except Permanent:
                    s.close()
                    raise
            s.settimeout(TIMEOUT_S)
            return s
        except (OSError, ssl.SSLError) as e:
            raise Transient(_short(e)) from e

    def _peer_closed(self) -> bool:
        """¿Cerró el receptor la conexión? Un receptor syslog nunca escribe: si el socket se puede leer, es su cierre (o
        una alerta TLS). Escribir en ella «saldría bien» y se perdería: el kernel aún no sabe que está muerta."""
        try:
            readable, _w, _x = select.select([self.sock], [], [], 0)
        except (OSError, ValueError):
            return True
        return bool(readable)

    def send(self, messages: list[bytes]) -> None:
        if self.sock is not None and self.transport != "udp" and self._peer_closed():
            self.close()
        if self.sock is None:
            self.sock = self._connect()
            if self.transport != "udp":
                try:
                    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                except OSError:
                    pass
        try:
            if self.transport == "udp":
                for m in messages:
                    self.sock.send(m)
                return
            frames = (b"%d " % len(m) + m if self.framing == "octet" else m.replace(b"\n", b" ") + b"\n"
                      for m in messages)
            self.sock.sendall(b"".join(frames))
        except (OSError, ssl.SSLError) as e:
            self.close()
            raise Transient(_short(e)) from e

    def close(self) -> None:
        if self.sock is not None:
            if isinstance(self.sock, ssl.SSLSocket):
                try:   # close_notify: el receptor ve un cierre limpio, no «TLS terminado de mala manera»
                    self.sock.settimeout(1.0)
                    self.sock = self.sock.unwrap()
                except (OSError, ssl.SSLError, ValueError):
                    pass
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None


# ── HTTPS ────────────────────────────────────────────────────────────────────
def _loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url: str) -> urllib.parse.SplitResult:
    """https:// siempre; http:// solo hacia el propio host (un relé local)."""
    u = urllib.parse.urlsplit(str(url or ""))
    if not u.hostname or u.scheme not in ("https", "http") or (u.scheme == "http" and not _loopback(u.hostname)):
        raise Permanent("the URL must be https:// (http:// only to this same host)")
    return u


def _retry_after(value) -> float | None:
    try:
        return max(0.0, min(3600.0, float(value)))
    except (TypeError, ValueError):
        return None


def proxy_problem(url, with_user: bool = False) -> str | None:
    """Por qué esa URL no vale como proxy de un destino, o None. http://host:port (el túnel hasta el destino ya es TLS);
    ni espacios, ni saltos, ni comillas, ni ruta. Usuario y clave solo con `with_user`: los que llegan por la entrada
    estándar y se guardan con los secretos, nunca por la línea de órdenes, que lee cualquiera en este equipo."""
    if not isinstance(url, str) or not url:
        return tr("empty")
    if any(ch.isspace() or ch in "\"'`\\" or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        return tr("no spaces, line breaks or quotes")
    p = urllib.parse.urlsplit(url)
    if p.username is not None or "@" in p.netloc:
        if not with_user:
            return tr("a proxy with a user and a password does not go on the command line, where anyone on this host "
                      "can read it: give it with --proxy-stdin")
    try:
        port = p.port
    except ValueError:
        port = 0
    if p.scheme != "http" or not p.hostname or port == 0 or p.path not in ("", "/") or p.query or p.fragment \
            or "#" in url or "?" in url:
        return tr("http://host:port (the tunnel to the destination is already TLS)")
    return None


def _proxy_for(u: urllib.parse.SplitResult, proxy: str | None):
    """(host, puerto, cabeceras del CONNECT) del proxy por el que ir, o None. Con usuario y clave, el CONNECT lleva
    Proxy-Authorization (Basic): el proxy los pide antes de abrir el túnel, y el túnel sigue siendo TLS."""
    if proxy:
        p = urllib.parse.urlsplit(proxy)
    else:
        env = urllib.request.getproxies().get(u.scheme)
        if not env or urllib.request.proxy_bypass(u.hostname or ""):
            return None
        p = urllib.parse.urlsplit(env if "://" in env else f"http://{env}")
    if not p.hostname:
        return None
    headers = {}
    if p.username is not None:
        cred = f"{urllib.parse.unquote(p.username)}:{urllib.parse.unquote(p.password or '')}"
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode("utf-8")).decode("ascii")
    return p.hostname, p.port or 3128, headers


def post(url: str, body: bytes, headers: dict | None = None, ca: str | None = None, pin: str | None = None,
         proxy: str | None = None, timeout: float = TIMEOUT_S, want_body: bool = False):
    """POST sin seguir redirecciones. Devuelve el estado 2xx (o, con `want_body`, (estado, cuerpo)); lanza Transient o
    Permanent en lo demás."""
    u = check_url(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    via = _proxy_for(u, proxy)
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(via[0] if via else u.hostname, via[1] if via else port,
                                               context=tls_context(ca, pin=pin), timeout=timeout)
        else:
            conn = http.client.HTTPConnection(via[0] if via else u.hostname, via[1] if via else port,
                                              timeout=timeout)
        if via:
            conn.set_tunnel(u.hostname, port, headers=via[2] or None)
    except (OSError, ssl.SSLError) as e:
        raise Transient(_short(e)) from e
    try:
        try:
            conn.connect()
            if u.scheme == "https":
                _check_pin(conn.sock, pin)
            conn.request("POST", path, body=body, headers={"Content-Type": "application/json",
                                                           "User-Agent": f"arx/{__version__}", **(headers or {})})
            r = conn.getresponse()
            data = r.read(MAX_RESPONSE)
        except ssl.SSLCertVerificationError as e:
            raise Permanent(_short(e)) from e
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            raise Transient(_short(e)) from e
        if 200 <= r.status < 300:
            return (r.status, data) if want_body else r.status
        if r.status in (408, 425, 429) or r.status >= 500:
            raise Transient(f"HTTP {r.status}", _retry_after(r.getheader("Retry-After")))
        if 300 <= r.status < 400:
            raise Permanent(f"HTTP {r.status}: redirects are not followed (use the final URL)")
        raise Permanent(f"HTTP {r.status}")
    finally:
        conn.close()


def signature(secret: bytes, body: bytes, ts: int | None = None) -> str:
    """`X-Arx-Signature: t=<unix>,v1=<hex>`: HMAC-SHA256 de `<t>.<cuerpo>`. El receptor rechaza lo viejo (reenvíos)."""
    ts = int(time.time()) if ts is None else ts
    mac = hmac.new(secret, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


def verify_signature(secret: bytes, body: bytes, header: str, tolerance_s: int = 300, now: float | None = None) -> bool:
    """Lo que hace el receptor (documentado en el manual; lo usan las pruebas y `arx export verify`)."""
    try:
        parts = dict(p.split("=", 1) for p in str(header).split(","))
        ts = int(parts["t"])
    except (KeyError, ValueError):
        return False
    now = time.time() if now is None else now
    if abs(now - ts) > tolerance_s:
        return False
    want = hmac.new(secret, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, parts.get("v1", ""))


# ── correo ───────────────────────────────────────────────────────────────────
def send_mail(host: str, port: int | None, security: str, sender: str, to: list[str], subject: str, body: str,
              user: str | None = None, password: str | None = None, ca: str | None = None,
              attachments: list | None = None) -> None:
    """SMTP con STARTTLS (587) o TLS directo (465), con el certificado verificado. Sin cifrar, solo a un relé local."""
    import smtplib
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid

    if security not in ("starttls", "tls", "none"):
        raise Permanent(f"unknown smtp security: {security}")
    if security == "none" and not _loopback(host):
        raise Permanent("unencrypted SMTP is only allowed to a relay on this same host")
    msg = EmailMessage()
    try:
        msg["Subject"] = subject
        msg["From"] = sender
        msg["To"] = ", ".join(to)
    except ValueError as e:   # una cabecera con saltos de línea: inyección, no se manda
        raise Permanent(_short(e)) from e
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=(sender.rpartition("@")[2] or None))
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(body)
    for name, data, maintype, subtype in attachments or ():   # 0.1.3 (F2): the expired action log, by mail
        msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    port = int(port or (465 if security == "tls" else 587 if security == "starttls" else 25))
    try:
        if security == "tls":
            client = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT_S * 2, context=tls_context(ca))
        else:
            client = smtplib.SMTP(host, port, timeout=TIMEOUT_S * 2)
        with client:
            if security == "starttls":
                client.starttls(context=tls_context(ca))
            if user:
                client.login(user, password or "")
            client.send_message(msg)
    except (smtplib.SMTPAuthenticationError, smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused,
            smtplib.SMTPNotSupportedError, ssl.SSLCertVerificationError) as e:
        raise Permanent(_short(e)) from e
    except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
        raise Transient(_short(e)) from e
