#!/usr/bin/env python3
"""Un Telegram falso para el lab: misma forma de API, sin salir de la red aislada. Arx habla con él
por HTTP de verdad, desde el servicio real. /inject mete un mensaje; /sent dice lo que Arx envió.

Los mensajes llevan la forma de la Bot API (Update → Message, con su Chat y su User): «chat.type» siempre, y «from»
con la persona que escribe. /inject recibe {"chat": id, "text": …} y, si hace falta, "type" (private, group,
supergroup; por defecto, por el id como en Telegram: positivo, privado; por debajo de -10^12, supergrupo; si no, grupo)
y "from" (en un privado, la misma persona del chat; en un grupo, obligatorio). Uso: fake-telegram.py [puerto] (8081)."""
import json
import queue
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

inbox: "queue.Queue[dict]" = queue.Queue()
sent: list[dict] = []
next_id = [1]


def message(data: dict, n: int) -> dict:
    """Un Message como lo manda Telegram por getUpdates."""
    cid, text = int(data["chat"]), str(data["text"])
    ctype = data.get("type") or ("private" if cid > 0 else "supergroup" if cid < -10 ** 12 else "group")
    uid = int(data["from"] if ctype != "private" else data.get("from", cid))   # en un grupo, quién escribe
    person = {"id": uid, "is_bot": False, "first_name": "Lab", "last_name": str(uid), "username": f"lab{uid}",
              "language_code": "es"}
    chat = ({"id": cid, "first_name": person["first_name"], "last_name": person["last_name"],
             "username": person["username"], "type": "private"} if ctype == "private" else
            {"id": cid, "title": "Lab ops", "type": ctype})
    msg = {"message_id": n, "from": person, "chat": chat, "date": int(time.time()), "text": text}
    if text.startswith("/"):
        msg["entities"] = [{"offset": 0, "length": len(text.split()[0]), "type": "bot_command"}]
    return msg


class Handler(BaseHTTPRequestHandler):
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
        self._send(sent)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/inject":
            next_id[0] += 1
            inbox.put({"update_id": next_id[0], "message": message(data, next_id[0])})
            self._send({"ok": True})
        elif self.path.endswith("/getUpdates"):
            try:
                self._send({"ok": True, "result": [inbox.get(timeout=min(int(data.get("timeout", 1)), 2))]})
            except queue.Empty:
                self._send({"ok": True, "result": []})
        elif self.path.endswith("/sendMessage"):
            sent.append(data)
            self._send({"ok": True, "result": {}})
        else:
            self._send({"ok": True, "result": {}})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 8081), Handler).serve_forever()
