"""Arx · witness_echo — el testigo escucha los cebos con eco que llevan un nombre del cliente (0.1.3, B67).

`arx witness echo on` abre en el testigo los puertos habituales de cada servicio (ownecho.PORTS). Quien usa un cebo de un
servidor (`db-k3v9….ecos.ejemplo.com`) llama aquí; el testigo lee el nombre, contesta lo que contestaría ese servicio con
una credencial que no vale, apunta quién fue y avisa por sus canales. El servidor recoge los usos en su siguiente vuelta
(`/v1/echo`, firmado con su llave del latido), los confirma y entonces se borran de aquí.

  · De cada cebo el testigo solo tiene un resumen, el tipo y su número público: ni nombres, ni rutas, ni credenciales.
  · Lo que llega es de desconocidos: plazo corto por conexión, tope de conexiones en total y por origen, 8 KB leídos como
    mucho, nada se ejecuta ni se reenvía, y de un nombre que no es de un cebo no se guarda nada (solo se cuenta).
  · Un uso cuenta desde que se lee el nombre, aunque quien llama rechace el certificado (es propio y neutro).
"""
from __future__ import annotations

import ipaddress
import json
import os
import queue
import re
import secrets
import socket
import ssl
import struct
import threading
import time
from pathlib import Path

from arx import config, consensus, runcmd
from arx.i18n import tr
from arx.modules import ownecho, selfnet, treeops, vitals
from arx.redact import printable

CONF, STATE_NAME, DIR = "echo.json", "echo_state.json", "echo"
MIN_PORT = 1024                  # el testigo corre sin privilegios
TICK_S = 1.0
RETRY_S = 60.0                   # un puerto que no se pudo abrir se vuelve a intentar
CONN_S = 8.0                     # plazo total de una conexión, conteste lo que conteste quien llama
SLOTS, PER_IP = 48, 8
READ_MAX = 8192
GROUP_S = 600                    # usos seguidos del mismo origen con el mismo programa: una fila con su cuenta
ROWS_MAX, ROWS_PER_BAIT = 64, 24 # filas sin recoger de un servidor, y de un mismo cebo
DROP_DAYS = 14
TOLD_S = 6 * 3600                # el mismo cebo desde el mismo origen: un aviso cada tanto
TOLD_PER_BAIT = 6                # y de un cebo, como mucho estos avisos en ese tiempo
_LABEL = re.compile(r"[a-z0-9]{1,8}-[a-z2-7]{12}")
_REQUEST = re.compile(rb"([A-Z]{1,10}) (\S{1,4096}) HTTP/1\.[01]")
_KINDS = tuple(ownecho.SERVICES)
# quién llama, por su agente (tools/network-worker/src/canary.js, CLIENTS: los mismos vectores)
_CLIENTS = tuple((n, re.compile(p, f)) for n, p, f in (
    ("scanner", r"trufflehog|gitleaks|ggshield|gitguardian|detect-secrets|noseyparker|nosey parker|kingfisher|"
                r"secret-?scan", re.I),
    ("aws", r"aws-cli|aws-sdk|botocore|boto3|rclone|s3cmd|minio|cyberduck", re.I),
    ("kubectl", r"kubectl|client-go|kubernetes|helm|k9s|lens", re.I),
    ("npm", r"\bnpm/|yarn|pnpm|\bbun/", re.I),
    ("git", r"^git/|jgit|libgit2|go-git", re.I),
    ("http", r"curl|wget|python-requests|python-urllib|aiohttp|httpx|go-http-client|okhttp|node-fetch|axios|undici|"
             r"powershell|libwww-perl|java/", re.I),
    ("browser", r"mozilla/", re.I)))


def client_of(ua: str) -> str:
    return next((n for n, rx in _CLIENTS if rx.search(ua)), "other") if ua else "none"


def _ascii(text: str, n: int) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", text)[:n]


# ── ajustes (`arx witness echo`) ─────────────────────────────────────────────
def conf(base: Path) -> dict:
    raw = config.read_json(base / CONF, {})
    raw = raw if isinstance(raw, dict) else {}
    ports = dict(ownecho.PORTS)
    for svc, p in (raw.get("ports") if isinstance(raw.get("ports"), dict) else {}).items():
        if svc in ports and (p is None or type(p) is int and MIN_PORT <= p < 65536):
            ports[svc] = p
    return {"on": raw.get("on") is True, "ports": {s: p for s, p in ports.items() if p}, "rev": raw.get("rev")}


def _ensure_cert(base: Path) -> tuple[Path, Path]:
    """El certificado que ve quien usa un cebo: propio, corriente y distinto del que fijan los servidores."""
    cert, key = base / "tls" / "echo-cert.pem", base / "tls" / "echo-key.pem"
    if not cert.exists() or not key.exists():
        cert.parent.mkdir(parents=True, exist_ok=True)
        r = runcmd.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-days", "3650", "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
                       capture_output=True, text=True, timeout=60)
        if r.returncode != 0 or not cert.exists():
            raise OSError(tr("could not create the witness certificate with openssl: {e}",
                             e=(r.stderr or "").strip()[:200]))
        os.chmod(key, 0o600)
    return cert, key


def _context(base: Path, alpn: list[str]) -> ssl.SSLContext:
    cert, key = _ensure_cert(base)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    ctx.set_alpn_protocols(alpn)

    def named(sock, name, _ctx):   # en el saludo: cuenta aunque después rechace el certificado
        call = getattr(sock, "arx_call", None)
        if call is not None and name:
            call.named(name)
    ctx.sni_callback = named
    return ctx


# ── una llamada ──────────────────────────────────────────────────────────────
class _Call:
    """Una conexión: lee lo justo para saber qué cebo es y qué programa lo usa, y contesta que la credencial no vale."""

    def __init__(self, echo: "Echo", svc: str, sock: socket.socket, ip: str):
        self.echo, self.svc, self.sock, self.ip = echo, svc, sock, ip
        self.end = time.monotonic() + CONN_S
        self.tid, self.ua, self.method, self.client = None, "", "", None
        self.buf = b""

    def named(self, name: str) -> None:
        label = str(name).split(".", 1)[0].lower()
        if self.tid is None and _LABEL.fullmatch(label):
            self.tid = ownecho.tid_for(label)
            self.echo.probed(self.tid, self.svc)

    def _left(self) -> float:
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return left

    def _more(self) -> bool:
        self.sock.settimeout(self._left())
        got = self.sock.recv(4096)
        self.buf += got
        return bool(got)

    def _take(self, n: int) -> bytes:
        while len(self.buf) < n:
            if not self._more():
                raise ConnectionError
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send(self, data: bytes) -> None:
        self.sock.settimeout(self._left())
        self.sock.sendall(data)

    def _tls(self) -> None:
        self.sock.settimeout(self._left())
        tls = self.echo.contexts["pg" if self.svc == "pg" else "http"].wrap_socket(
            self.sock, server_side=True, do_handshake_on_connect=False)
        tls.arx_call = self
        self.sock = tls
        tls.do_handshake()

    def run(self) -> None:
        self.sock.settimeout(self._left())
        first = self.sock.recv(1, socket.MSG_PEEK)
        if first == b"\x16":
            self._tls()
        self._postgres() if self.svc == "pg" else self._http()

    def _http(self) -> None:
        while b"\r\n\r\n" not in self.buf and b"\n\n" not in self.buf and len(self.buf) < READ_MAX:
            if not self._more():
                break
        m = _REQUEST.match(self.buf)
        if not m:
            return
        self.method = m.group(1).decode("ascii")
        for raw in self.buf[:READ_MAX].split(b"\n")[1:]:
            k, _, v = raw.partition(b":")
            k, v = k.strip().lower(), v.strip().decode("latin-1")
            if k == b"host":
                self.named(v)
            elif k == b"user-agent" and not self.ua:
                self.ua = _ascii(v, 100)
        self._send(answer(self.svc, m.group(2).decode("latin-1")))

    def _postgres(self) -> None:
        for _ in range(4):
            size, code = struct.unpack("!ii", self._take(8))
            if code == ownecho.PG_SSL and not isinstance(self.sock, ssl.SSLSocket):
                self.client = "postgres"
                self._send(b"S")
                self._tls()
            elif code in (ownecho.PG_SSL, ownecho.PG_GSS):
                self._send(b"N")
            else:
                break
        if code >> 16 != 3 or not 8 <= size <= READ_MAX:
            return
        self.client = "postgres"
        words = self._take(size - 8).split(b"\0")
        given = dict(zip(words[::2], words[1::2]))
        self.ua = _ascii(given.get(b"application_name", b"").decode("latin-1"), 100)
        user = _ascii(given.get(b"user", b"").decode("latin-1"), 63)
        self._send(b"R" + struct.pack("!ii", 8, 3))
        kind, size = struct.unpack("!ci", self._take(5))
        if kind != b"p" or not 4 <= size <= 1024:
            return
        word = self._take(size - 4).rstrip(b"\0").decode("utf-8", "replace")
        if self.tid is None:   # un cliente que no manda el nombre: la contraseña es de un solo cebo
            self.tid = self.echo.by_password(ownecho.pw_digest(word))
        body = b"".join(c + v.encode("utf-8") + b"\0" for c, v in (
            (b"S", "FATAL"), (b"V", "FATAL"), (b"C", "28P01"),
            (b"M", f'password authentication failed for user "{user}"'))) + b"\0"
        self._send(b"E" + struct.pack("!i", len(body) + 4) + body)


def answer(svc: str, path: str = "/") -> bytes:
    """Lo que ese servicio contesta a una credencial que no vale; igual exista el cebo o no."""
    status, more, kind = "401 Unauthorized", "", "application/json"
    if svc == "kube":
        body = json.dumps({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                           "message": "Unauthorized", "reason": "Unauthorized", "code": 401})
    elif svc == "npm":
        body = json.dumps({"error": "Unable to authenticate, need: Bearer"})
    elif svc == "git":
        body, kind, more = "HTTP Basic: Access denied\n", "text/plain", 'WWW-Authenticate: Basic realm="GitLab"\r\n'
    elif svc == "es":
        reason = f"unable to authenticate user for REST request [{_ascii(path, 64)}]"
        why = {"type": "security_exception", "reason": reason}
        body = json.dumps({"error": {"root_cause": [why], **why}, "status": 401})
        more = 'WWW-Authenticate: Basic realm="security" charset="UTF-8"\r\n'
    else:
        status, kind = "403 Forbidden", "application/xml"
        body = ('<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidAccessKeyId</Code><Message>The AWS Access Key '
                "Id you provided does not exist in our records.</Message></Error>")
    raw = body.encode("utf-8")
    return (f"HTTP/1.1 {status}\r\nContent-Type: {kind}\r\n{more}Content-Length: {len(raw)}\r\n"
            "Connection: close\r\n\r\n").encode("latin-1", "replace") + raw


# ── los oyentes ──────────────────────────────────────────────────────────────
class _Listener:
    """Un puerto: acepta en su hilo y atiende cada conexión en otro, con los topes de Echo."""

    def __init__(self, echo: "Echo", svc: str, port: int, host: str | None = None):
        self.echo, self.svc = echo, svc
        if host is None and socket.has_dualstack_ipv6():
            self.sock = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True, backlog=64)
        else:
            self.sock = socket.create_server((host or "0.0.0.0", port), backlog=64)  # noqa: S104 - es su cometido
        self.sock.settimeout(1.0)   # cerrar un socket no despierta a quien espera en él en todos los sistemas
        self.port = self.sock.getsockname()[1]
        self.open = True
        threading.Thread(target=vitals.keep, args=(self._accept,), name=f"arx-echo-{svc}", daemon=True).start()

    def _accept(self) -> None:
        while self.open:
            try:
                conn, addr = self.sock.accept()
            except TimeoutError:
                continue
            except OSError:
                if not self.open:
                    return
                time.sleep(0.2)   # sin descriptores: se espera, no se deja de escuchar
                continue
            ip = selfnet.canon(addr[0]) or "?"
            if not self.echo.admit(ip):
                conn.close()
                continue
            try:
                threading.Thread(target=self._serve, args=(conn, ip), name="arx-echo-call", daemon=True).start()
            except RuntimeError:
                self.echo.release(ip)
                conn.close()

    def _serve(self, conn: socket.socket, ip: str) -> None:
        call = _Call(self.echo, self.svc, conn, ip)
        try:
            call.run()
        except (OSError, ValueError, struct.error):
            pass   # se cortó, tardó o no hablaba lo esperado: lo leído hasta ahí cuenta igual
        finally:
            try:
                call.sock.close()
            finally:
                self.echo.release(ip)
                self.echo.came(call)

    def close(self) -> None:
        self.open = False
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


# ── el testigo ───────────────────────────────────────────────────────────────
class Echo:
    def __init__(self, w, host: str | None = None):
        self.w, self.base, self.host = w, w.base, host
        self.lock = threading.RLock()
        self.contexts: dict[str, ssl.SSLContext] = {}
        self.listeners: dict[str, _Listener] = {}
        self.failed: dict[str, str] = {}
        self.retry_at = 0.0
        self.state: dict[str, dict] = {}
        self.dirty: set[str] = set()
        self.probes: dict[str, dict] = {}
        self.outside: dict[str, int] = {}
        self.calls: dict[str, int] = {}
        self.told: dict[tuple, float] = {}
        self.news: queue.Queue = queue.Queue(256)
        self.saved = None
        self.on = False
        old = config.read_json(self.base / STATE_NAME, {})
        if isinstance(old, dict) and isinstance(old.get("outside"), dict):
            self.outside = {k: v for k, v in old["outside"].items() if k in ownecho.PORTS and type(v) is int}
        for aid in list(w.agents):
            self._of(aid)

    # estado por servidor
    def _path(self, aid: str) -> Path:
        return self.base / DIR / f"{aid}.json"

    def _of(self, aid: str) -> dict:
        s = self.state.get(aid)
        if s is None:
            raw = config.read_json(self._path(aid), {})
            s = raw if isinstance(raw, dict) else {}
            for f, kind in (("ids", list), ("trust", list), ("hits", list), ("dropped", dict)):
                if not isinstance(s.get(f), kind):
                    s[f] = kind()
            self.state[aid] = s
        return s

    def _owners(self, i: int, value: str) -> list[tuple[str, list]]:
        return [(aid, row) for aid in list(self.w.agents) for row in self._of(aid)["ids"] if row[i] == value]

    def by_password(self, digest: str) -> str | None:
        with self.lock:
            return next((row[0] for _aid, row in self._owners(3, digest)), None)

    # topes
    def admit(self, ip: str) -> bool:
        with self.lock:
            if self.calls.get(ip, 0) >= PER_IP or sum(self.calls.values()) >= SLOTS:
                return False
            self.calls[ip] = self.calls.get(ip, 0) + 1
            return True

    def release(self, ip: str) -> None:
        with self.lock:
            n = self.calls.get(ip, 0) - 1
            if n > 0:
                self.calls[ip] = n
            else:
                self.calls.pop(ip, None)

    # lo que llega
    def probed(self, tid: str, svc: str) -> None:
        """El nombre de la comprobación del servidor: se apunta en el saludo, antes de contestarle."""
        with self.lock:
            p = self.probes.get(tid)
            if p is not None:
                p["seen"][svc] = int(self.w.now())

    def came(self, call: _Call) -> None:
        now = int(self.w.now())
        with self.lock:
            homes = {s.get("ip") for s in self.state.values()}
            if call.ip not in homes and not _inner(call.ip):
                self.outside[call.svc] = now
            if call.tid is None or call.tid in self.probes:
                return
            client = call.client or client_of(call.ua)
            for aid, row in self._owners(0, call.tid):
                self._note(aid, row, call, client, now)

    def _note(self, aid: str, row: list, call: _Call, client: str, now: int) -> None:
        s = self._of(aid)
        self.dirty.add(aid)
        for h in s["hits"]:
            if (h["tid"], h["ip"], h["client"]) == (row[0], call.ip, client) and not h.get("sent") \
                    and now - h["last"] <= GROUP_S:
                h["n"], h["last"] = h["n"] + 1, now
                return
        if len(s["hits"]) >= ROWS_MAX or sum(1 for h in s["hits"] if h["tid"] == row[0]) >= ROWS_PER_BAIT:
            key = f"{row[0]}:{now // 86400}"
            s["dropped"][key] = s["dropped"].get(key, 0) + 1
        else:
            s["hits"].append({"hid": secrets.token_hex(16), "tid": row[0], "svc": call.svc, "ip": call.ip,
                              "client": client, "ua": call.ua, "method": call.method, "at": now, "last": now, "n": 1})
        self._tell(aid, row, call, client, now)

    def _tell(self, aid: str, row: list, call: _Call, client: str, now: int) -> None:
        key = (aid, row[0], call.ip)
        self.told = {k: t for k, t in self.told.items() if now - t < TOLD_S}
        if key in self.told or sum(1 for k in self.told if k[:2] == key[:2]) >= TOLD_PER_BAIT:
            return
        s = self._of(aid)
        sev = "info" if _trusted(call.ip, s["trust"]) else "high" if call.ip == s.get("ip") else "crit"
        text = {"crit": tr("someone used the credentials of a bait of this server ({kind} · {id}) from {ip} ({client}): "
                           "they were read there and taken away. Look on that server for who read it "
                           "(sudo arx canaries echo) and treat it as broken into", kind=row[1], id=row[2], ip=call.ip,
                           client=client),
                "high": tr("the credentials of a bait of this server ({kind} · {id}) were used from the server itself "
                           "({ip}, {client}): someone on it is trying what they find. Look there: sudo arx canaries echo",
                           kind=row[1], id=row[2], ip=call.ip, client=client),
                "info": tr("a bait of this server ({kind} · {id}) was used from {ip} ({client}), a source you trust",
                           kind=row[1], id=row[2], ip=call.ip, client=client)}[sev]
        try:
            self.news.put_nowait((aid, sev, text))
            self.told[key] = now
        except queue.Full:
            pass   # sigue en su fila: el servidor lo recoge y avisa él

    # el intercambio con el servidor
    def exchange(self, aid: str, body: dict, ip: str) -> tuple[int, dict]:
        eseq = body.get("eseq")
        if type(eseq) is not int or not 0 < eseq < 2 ** 53:
            return 400, {"ok": False, "error": "bad echo"}
        with self.lock:
            s = self._of(aid)
            if eseq <= int(s.get("eseq") or 0):
                return 409, {"ok": False, "error": "old", "last": int(s["eseq"])}
            s["eseq"], s["ip"] = eseq, selfnet.canon(ip)
            s["ids"] = [r for r in body.get("ids")[:ownecho.MAX_IDS] if _good_id(r)] \
                if isinstance(body.get("ids"), list) else []
            s["trust"] = [t for t in body.get("trust")[:64] if isinstance(t, str) and len(t) <= 64] \
                if isinstance(body.get("trust"), list) else []
            ack = {h for h in body.get("ack")[:512] if isinstance(h, str)} if isinstance(body.get("ack"), list) else set()
            live = {r[0] for r in s["ids"]}
            s["hits"] = [h for h in s["hits"] if h["hid"] not in ack and h["tid"] in live]
            today = int(self.w.now()) // 86400
            s["dropped"] = {k: n for k, n in s["dropped"].items()
                            if k.split(":")[0] in live and today - int(k.split(":")[1]) <= DROP_DAYS}
            if not conf(self.base)["on"]:
                self._write(aid)
                return 200, {"ok": True, "off": True}
            for h in s["hits"]:
                h["sent"] = True
            probe = body.get("probe")
            seen = {}
            if isinstance(probe, str) and ownecho._HEX64.fullmatch(probe):
                if probe not in self.probes:
                    self.probes = {t: p for t, p in self.probes.items() if p["aid"] != aid}
                    self.probes[probe] = {"aid": aid, "seen": {}}
                seen = dict(self.probes[probe]["seen"])
            self._write(aid)   # antes de contestar: lo que el servidor da por escuchado está en el disco
            return 200, {
                "ok": True, "have": sorted(live), "ports": {k: x.port for k, x in self.listeners.items()},
                "failed": dict(self.failed), "probe": seen, "outside": dict(self.outside), "you": s["ip"],
                "hits": [{k: v for k, v in h.items() if k not in ("sent", "last")} for h in s["hits"]],
                "dropped": [{"tid": k.split(":")[0], "day": int(k.split(":")[1]), "n": n}
                            for k, n in s["dropped"].items()]}

    def _write(self, aid: str) -> None:
        (self.base / DIR).mkdir(mode=0o700, exist_ok=True)
        config.write_json(self._path(aid), self.state[aid])
        self.dirty.discard(aid)

    # una vuelta del hilo
    def tick(self) -> None:
        c = conf(self.base)
        now = time.monotonic()
        self.on = c["on"]
        want = c["ports"] if c["on"] else {}
        for svc, x in list(self.listeners.items()):
            if want.get(svc) != x.port:
                x.close()
                with self.lock:
                    del self.listeners[svc]
        self.failed = {k: v for k, v in self.failed.items() if k in want}
        if any(s not in self.listeners for s in want) and (now >= self.retry_at or self.saved != self._facts(c)):
            self.retry_at = now + RETRY_S
            self._open(want)
        facts = self._facts(c)
        if facts != self.saved:
            config.write_json(self.base / STATE_NAME, {**facts, "outside": dict(self.outside)})
            self.saved = facts
        with self.lock:
            for aid in list(self.state):
                if aid not in self.w.agents:   # un servidor que ya no está
                    self.state.pop(aid)
                    self.dirty.discard(aid)
                    treeops.remove(self._path(aid))
            for aid in list(self.dirty):
                self._write(aid)

    def _facts(self, c: dict) -> dict:
        return {"rev": c["rev"], "on": c["on"], "ports": {k: x.port for k, x in self.listeners.items()},
                "failed": dict(self.failed), "heard": {k: v // 3600 for k, v in self.outside.items()}}

    def _open(self, want: dict) -> None:
        try:
            if not self.contexts:
                self.contexts = {"http": _context(self.base, ["http/1.1"]), "pg": _context(self.base, ["postgresql"])}
        except (OSError, ssl.SSLError) as e:
            self.failed = {s: printable(e)[:120] for s in want}
            return
        for svc, port in want.items():
            if svc in self.listeners:
                continue
            try:
                x = _Listener(self, svc, port, self.host)
            except OSError as e:
                self.failed[svc] = printable(os.strerror(e.errno) if e.errno else e)[:120]
                continue
            with self.lock:
                self.listeners[svc] = x
            self.failed.pop(svc, None)

    def close(self) -> None:
        for x in self.listeners.values():
            x.close()
        self.listeners = {}


def _inner(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_global
    except ValueError:
        return True


def _trusted(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in nets:
        try:
            if a in ipaddress.ip_network(n, strict=False):
                return True
        except (ValueError, TypeError):
            continue
    return False


def _good_id(r) -> bool:
    return isinstance(r, list) and len(r) == 4 and all(isinstance(x, str) for x in r) \
        and bool(ownecho._HEX64.fullmatch(r[0])) and r[1] in _KINDS and bool(re.fullmatch(r"[0-9a-f]{16}", r[2])) \
        and (not r[3] or bool(ownecho._HEX64.fullmatch(r[3])))


_new = threading.Lock()


def of(w, host: str | None = None) -> Echo:
    with _new:
        if getattr(w, "_echo", None) is None:
            w._echo = Echo(w, host)
        return w._echo


def exchange(w, body: dict, ip: str) -> tuple[int, dict]:
    """`POST /v1/echo`: el latido firmado del servidor con `echo` dentro. La firma se comprueba como en `/v1/beat`."""
    from arx.modules import witness_server as ws
    aid = body.get("agent")
    with w.lock:
        a = w.agents.get(aid) if ws._hex(aid, 32) else None
        if a is None:
            return 404, {"ok": False, "error": "unknown agent"}
        p = consensus.unseal(body.get("sealed"), a["pub"])
        if p is None:
            w.alert(a, "high", "bad_signature", tr("a beat arrived with a signature that is not this server's: someone is "
                                                   "impersonating it"))
            w._save()
            return 403, {"ok": False, "error": "bad signature"}
    if p.get("agent") != aid or p.get("v") != 1 or p.get("type") != "beat" or not isinstance(p.get("echo"), dict):
        return 400, {"ok": False, "error": "bad beat"}
    return of(w).exchange(aid, p["echo"], ip)


def loop(w, stop: threading.Event, every: float = TICK_S) -> None:
    """El hilo del testigo: abre y cierra los puertos según `arx witness echo` y da los avisos."""
    e = of(w)
    try:
        while not stop.is_set():
            e.tick()
            try:
                aid, sev, text = e.news.get(timeout=every)
            except queue.Empty:
                continue
            a = w.agents.get(aid)
            if a is not None:
                w.alert(a, sev, None, text)
    finally:
        e.close()


# ── `arx witness echo` ───────────────────────────────────────────────────────
def parse_ports(given: list[str]) -> dict | None:
    """`svc=puerto` o `svc=off`; None si algo no vale."""
    out = {}
    for item in given:
        svc, _, val = item.partition("=")
        if svc not in ownecho.PORTS or not (val == "off" or val.isascii() and val.isdigit()
                                            and MIN_PORT <= int(val) < 65536):
            return None
        out[svc] = None if val == "off" else int(val)
    return out


def _wait_state(base: Path, rev, wait_s: float) -> dict | None:
    end = time.monotonic() + wait_s
    while True:
        st = config.read_json(base / STATE_NAME, {})
        if isinstance(st, dict) and st.get("rev") == rev:
            return st
        if time.monotonic() >= end:
            return None
        time.sleep(0.2)


def _answers(port: int) -> bool:
    for host in ("127.0.0.1", "::1"):
        try:
            socket.create_connection((host, port), timeout=1).close()
            return True
        except OSError:
            continue
    return False


def _save_conf(base: Path, action: str, ports: dict) -> bool:
    """Guarda lo pedido sobre lo que ya había; False (y nada cambia) si dos servicios quedarían en el mismo puerto."""
    from arx.modules import witness_server as ws
    with ws._flock(base, "echo"):
        raw = config.read_json(base / CONF, {})
        raw = raw if isinstance(raw, dict) else {}
        kept = {**(raw.get("ports") if isinstance(raw.get("ports"), dict) else {}), **ports}
        used = [p for p in {**ownecho.PORTS, **kept}.values() if p]
        if len(used) != len(set(used)):
            return False
        on = action == "on" if action in ("on", "off") else raw.get("on") is True
        ws._json_write(base / CONF, {"on": on, "ports": kept, "rev": secrets.token_hex(8)})
    return True


def run_cli(base: Path, action: str, given: list[str], wait_s: float = 8.0) -> int:
    ports = parse_ports(given)
    if ports is None:
        print(tr("Not valid: --port takes {names} and a port from 1024 up, or off (--port es=9201, --port git=off)",
                 names=", ".join(ownecho.PORTS)))
        return 1
    if not (base / "tls" / "cert.pem").exists():
        print(tr("There is no witness here yet: arx witness install (or arx witness serve)."))
        return 1
    if (action in ("on", "off") or ports) and not _save_conf(base, action, ports):
        print(tr("Two services cannot share a port. Nothing changed."))
        return 1
    c = conf(base)
    st = _wait_state(base, c["rev"], wait_s if c["rev"] else 0)
    if not c["on"]:
        print(tr("▸ The witness does not listen for baits (arx witness echo on)"))
        return 0
    up = st is not None and any(_answers(p) for p in (st.get("ports") or {}).values())
    print(tr("▸ The witness listens for the baits of its servers"))
    for svc, port in c["ports"].items():
        why = ((st or {}).get("failed") or {}).get(svc)
        print(f"   {svc:<5} {port:<6} " + (tr("could not open: {e}", e=printable(why)) if why else
                                           tr("listening") if up else tr("waiting for the witness service")))
    if not up:
        print(tr("  ⚠ the witness service is not running with this yet: systemctl restart arx-witness"))
        return 1
    print(tr("  1. open those ports in this machine's firewall, to everyone"))
    print(tr("  2. in the DNS of your domain, one entry:  *.echo.example.com → the public address of this machine"))
    print(tr("  3. on each server:  sudo arx canaries own-zone echo.example.com"))
    return 1 if (st.get("failed") or {}) else 0
