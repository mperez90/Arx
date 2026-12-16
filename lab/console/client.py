#!/usr/bin/env python3
"""Cliente del lab de la consola (0.1.2): corre DENTRO de la VM y habla con la pantalla como lo haría un navegador.

  client.py login     --password P --secret S [--via loopback|outside|nginx|badproxy] [--xff IP] [--out F]
  client.py get       RUTA --session F [--via …]
  client.py post      RUTA JSON --session F [--via …]
  client.py passkey   enroll|login --code C --out F         (por localhost:UI, con una passkey Ed25519 de software)
  client.py brake     --n 100                               (n códigos malos desde fuera, cada uno de otra dirección)
  client.py code      --secret S                            (el código TOTP de ahora)

Lo que imprime es una línea JSON: {"status": …, "body": …, "secure": …}. Las vías:
  loopback   http://127.0.0.1:UI con Host 127.0.0.1:UI (lo que llega por el túnel SSH)
  outside    http://127.0.0.1:UI con Host console.lab y X-Forwarded-Proto https (lo que manda un proxy bien puesto)
  nginx      https://127.0.0.1:8443 (nginx de verdad, con Host, X-Forwarded-Proto y X-Forwarded-For)
  badproxy   https://127.0.0.1:8444 (nginx sin «proxy_set_header Host»: llega Host 127.0.0.1:UI, con
             X-Forwarded-For; con --behind-tls la pantalla lo dice y las passkeys no valdrían)
  noproto    http://127.0.0.1:UI con Host console.lab y sin X-Forwarded-Proto (un proxy mal puesto: 421)
  localhost  http://localhost:UI (el túnel, con el nombre que admite WebAuthn: las passkeys del lab)
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import ssl
import struct
import sys
import time

UI = 18446
NAME = "console.lab"
SRC = "/tmp/arxsrc"


def totp_now(secret: str, offset: int = 0) -> str:
    key = base64.b32decode(secret)
    h = hmac.new(key, struct.pack(">Q", int(time.time() // 30) + offset), hashlib.sha1).digest()
    o = h[-1] & 15
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10**6).zfill(6)


def conn(via: str):
    if via in ("nginx", "badproxy"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return http.client.HTTPSConnection("127.0.0.1", 8443 if via == "nginx" else 8444, context=ctx, timeout=30)
    return http.client.HTTPConnection("127.0.0.1", UI, timeout=30)


def headers(via: str, xff: str | None = None) -> dict:
    if via == "loopback":
        return {"Host": f"127.0.0.1:{UI}", "Origin": f"http://127.0.0.1:{UI}"}
    if via == "localhost":
        return {"Host": f"localhost:{UI}", "Origin": f"http://localhost:{UI}"}
    if via == "outside":
        h = {"Host": NAME, "X-Forwarded-Proto": "https", "Origin": f"https://{NAME}"}
        if xff:
            h["X-Forwarded-For"] = xff
        return h
    if via == "noproto":
        return {"Host": NAME, "Origin": f"https://{NAME}"}
    if via == "nginx":
        return {"Host": NAME, "Origin": f"https://{NAME}"}
    return {"Host": NAME, "Origin": f"https://{NAME}"}     # badproxy: nginx lo cambia


def call(method: str, path: str, body=None, via: str = "loopback", session: dict | None = None,
         xff: str | None = None) -> dict:
    h = headers(via, xff)
    if body is not None:
        h["Content-Type"] = "application/json"
    if session:
        h["Cookie"] = "arx_console=" + session["cookie"]
        h["X-Arx-CSRF"] = session.get("csrf") or ""
    c = conn(via)
    c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
    r = c.getresponse()
    raw = r.read().decode("utf-8", "replace")
    try:
        data = json.loads(raw)
    except ValueError:
        data = raw[:300]
    cookie = r.getheader("Set-Cookie") or ""
    out = {"status": r.status, "body": data, "secure": "Secure" in cookie}
    if cookie.startswith("arx_console=") and cookie.split(";")[0].split("=", 1)[1]:
        out["cookie"] = cookie.split(";")[0].split("=", 1)[1]
        out["csrf"] = data.get("csrf") if isinstance(data, dict) else None
    return out


def load(path):
    with open(path) as f:
        return json.load(f)


def save(path, r):
    if path and r.get("cookie"):
        with open(path, "w") as f:
            json.dump({"cookie": r["cookie"], "csrf": r.get("csrf")}, f)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("args", nargs="*")
    ap.add_argument("--password", default="")
    ap.add_argument("--secret", default="")
    ap.add_argument("--code", default="")
    ap.add_argument("--via", default="loopback")
    ap.add_argument("--xff", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--session", default=None)
    ap.add_argument("--n", type=int, default=100)
    a = ap.parse_args()
    if a.cmd == "code":
        print(totp_now(a.secret))
        return 0
    if a.cmd == "login":
        code = a.code or (totp_now(a.secret) if a.secret else "")
        body = {"code": code} if not a.password else {"password": a.password, "code": code}
        r = call("POST", "/api/login", body, via=a.via, xff=a.xff)
        save(a.out, r)
        print(json.dumps(r))
        return 0
    if a.cmd in ("get", "post"):
        sess = load(a.session) if a.session else None
        body = json.loads(a.args[1]) if a.cmd == "post" else None
        print(json.dumps(call(a.cmd.upper(), a.args[0], body, via=a.via, session=sess)))
        return 0
    if a.cmd == "passkey":
        sys.path.insert(0, f"{SRC}/src")
        sys.path.insert(0, f"{SRC}/tests")
        from test_0112_cuentas_passkeys import FakeAuthenticator
        key = FakeAuthenticator(tag="console-lab", rp_id="localhost", origin=f"http://localhost:{UI}")
        if a.args[0] == "enroll":
            r = call("POST", "/api/passkey/begin", {"code": a.code}, via="localhost")
            if r["status"] != 200 or not isinstance(r["body"], dict):
                print(json.dumps(r))
                return 0
            made = key.create(r["body"]["challenge"])
            r = call("POST", "/api/passkey/finish", {**made, "code": a.code, "label": "lab"}, via="localhost")
        else:
            r = call("POST", "/api/login/begin", {}, via="localhost")
            if r["status"] != 200 or not isinstance(r["body"], dict):
                print(json.dumps(r))
                return 0
            r = call("POST", "/api/login", key.get(r["body"]["challenge"]), via="localhost")
        save(a.out, r)
        print(json.dumps(r))
        return 0
    if a.cmd == "brake":
        seen = {}
        for i in range(a.n):
            ip = f"198.51.{100 + i // 250}.{1 + i % 250}"
            r = call("POST", "/api/login", {"password": "no es la clave de verdad", "code": "000000"}, via="outside",
                     xff=ip)
            seen[r["status"]] = seen.get(r["status"], 0) + 1
        print(json.dumps({"statuses": seen}))
        return 0
    print("unknown command", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
