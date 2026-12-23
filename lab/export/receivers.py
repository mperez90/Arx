#!/usr/bin/env python3
"""Receptores del lab de exportación (lab/export-lab.sh), en el Mac: las VMs los ven como host.lima.internal.

  · webhook HTTPS en :28443 (certificado de la CA del lab): guarda cada POST y comprueba X-Arx-Signature con la clave
    que el lab deja en WORK/hmac.key (la misma comprobación que documenta el manual);
  · SMTP con TLS directo en :28465: guarda cada mensaje;
  · un Telegram falso en :28081 (HTTP): getUpdates de una cola, /press mete un toque de botón, /say un mensaje, GET /sent
    devuelve lo que Arx envió (con el método: sendMessage, answerCallbackQuery, editMessageReplyMarkup).

  python3 receivers.py WORK
"""
import hashlib
import hmac
import json
import os
import queue
import socketserver
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WORK = sys.argv[1]
CERT, KEY = os.path.join(WORK, "host.pem"), os.path.join(WORK, "host.key")
lock = threading.Lock()


def append(name, obj):
    with lock, open(os.path.join(WORK, name), "a") as f:
        f.write(json.dumps(obj) + "\n")


def tls_server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    return ctx


# ── webhook ──────────────────────────────────────────────────────────────────
def sig_ok(body: bytes, header: str) -> bool:
    try:
        key = open(os.path.join(WORK, "hmac.key")).read().strip().encode()
        parts = dict(p.split("=", 1) for p in header.split(","))
        if abs(time.time() - int(parts["t"])) > 300:
            return False
        want = hmac.new(key, parts["t"].encode() + b"." + body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(want, parts["v1"])
    except (OSError, KeyError, ValueError):
        return False


class Hook(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            event = json.loads(body)
        except ValueError:
            event = None
        append("webhook.jsonl", {"path": self.path, "event": event, "id": self.headers.get("X-Arx-Event"),
                                 "signed": bool(self.headers.get("X-Arx-Signature")),
                                 "sig_ok": sig_ok(body, self.headers.get("X-Arx-Signature") or "")})
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


# ── SMTP con TLS directo ─────────────────────────────────────────────────────
class Smtp(socketserver.StreamRequestHandler):
    def handle(self):
        w = self.wfile.write
        w(b"220 arx-lab ESMTP\r\n")
        data_mode, buf = False, []
        for raw in self.rfile:
            line = raw.decode(errors="replace").rstrip("\r\n")
            if data_mode:
                if line == ".":
                    append("mail.jsonl", {"message": "\n".join(buf)})
                    buf, data_mode = [], False
                    w(b"250 queued\r\n")
                else:
                    buf.append(line)
                continue
            cmd = line.split(" ")[0].upper()
            if cmd in ("EHLO", "HELO"):
                w(b"250 arx-lab\r\n")
            elif cmd == "DATA":
                data_mode = True
                w(b"354 go\r\n")
            elif cmd == "QUIT":
                w(b"221 bye\r\n")
                return
            else:
                w(b"250 ok\r\n")


class TlsServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def get_request(self):
        sock, addr = super().get_request()
        return tls_server_context().wrap_socket(sock, server_side=True), addr


# ── Telegram falso ───────────────────────────────────────────────────────────
inbox: "queue.Queue[dict]" = queue.Queue()
sent: list = []
next_id = [100]
# la forma de la Bot API: en un chat privado, «from» es la persona del chat y «chat.type» es private
BOT = {"id": 777000111, "is_bot": True, "first_name": "Arx", "username": "arx_lab_bot"}


def _person(cid: int) -> dict:
    return {"id": cid, "is_bot": False, "first_name": "Lab", "username": f"lab{cid}", "language_code": "es"}


def _private(cid: int) -> dict:
    return {"id": cid, "first_name": "Lab", "username": f"lab{cid}", "type": "private"}


class Telegram(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        with lock:
            self._send(list(sent))

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        method = self.path.rsplit("/", 1)[-1]
        if self.path == "/press":
            next_id[0] += 1
            cid = int(data["chat"])
            inbox.put({"update_id": next_id[0], "callback_query": {
                "id": f"cq{next_id[0]}", "from": _person(cid), "chat_instance": f"ci{cid}", "data": data["data"],
                "message": {"message_id": data.get("message_id", 1), "from": BOT, "chat": _private(cid),
                            "date": int(time.time()), "text": "Arx"}}})
            return self._send({"ok": True})
        if self.path == "/say":
            next_id[0] += 1
            cid = int(data["chat"])
            inbox.put({"update_id": next_id[0], "message": {"message_id": next_id[0], "from": _person(cid),
                                                            "chat": _private(cid), "date": int(time.time()),
                                                            "text": data["text"]}})
            return self._send({"ok": True})
        if method == "getUpdates":
            try:
                return self._send({"ok": True, "result": [inbox.get(timeout=min(int(data.get("timeout", 1)), 2))]})
            except queue.Empty:
                return self._send({"ok": True, "result": []})
        with lock:
            sent.append({"method": method, **data})
            n = len(sent)
        self._send({"ok": True, "result": {"message_id": n}})


def main():
    # puertos altos: Lima reenvía al 127.0.0.1 del Mac los puertos que escuchan las VMs, y uno común chocaría
    hook = ThreadingHTTPServer(("127.0.0.1", 28443), Hook)
    hook.socket = tls_server_context().wrap_socket(hook.socket, server_side=True)
    servers = [hook, TlsServer(("127.0.0.1", 28465), Smtp), ThreadingHTTPServer(("127.0.0.1", 28081), Telegram)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("ready", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
