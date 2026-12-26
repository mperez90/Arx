"""Arx · console.cli — `arx console …` (W10, 0.1.0).

En el host de la consola (uno aparte, o el menos expuesto):
  arx console init [--listen IP:PUERTO] [--ui 127.0.0.1:8446] [--host NOMBRE …] [--behind-tls]
                                       la instala como servicio (es un testigo con pantalla), sin root
  arx console serve [--listen …] [--ui …]       en primer plano
  arx console pair [--url URL]                   un código de un solo uso para emparejar un servidor
  arx console sessions [--revoke ID | --revoke-all]
  arx console code --reset                       un código nuevo para entrar (cierra todas las sesiones)
  arx console passkey [--list | --remove N]      un código de alta para añadir una passkey desde el navegador (0.1.2)
  arx console password                           la clave de la consola: con el código, la otra forma de entrar (0.1.2)
En cada servidor protegido:
  arx witness add URL --pin …                    emparejar: pide el código (la consola se reconoce sola)
  arx console actions on|off [--url URL]         aceptar acciones de esa consola (con tu palabra)
  arx console status                             consolas, si aceptan acciones, último latido
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

from arx import config, totp
from arx.i18n import tr
from arx.redact import printable


def register(sub) -> None:
    p = sub.add_parser("console", help=tr("the light web console: your servers on one screen (self-hosted)"))
    s = p.add_subparsers(dest="console_cmd")
    pi = s.add_parser("init", help=tr("install the console here as a service (no root, its own user)"))
    pi.add_argument("--listen", default=None, help=tr("where servers send their beats (0.0.0.0:8445)"))
    pi.add_argument("--ui", default=None, help=tr("the screen, only on 127.0.0.1 (127.0.0.1:8446)"))
    pi.add_argument("--host", action="append", default=[], help=tr("another Host name the screen answers to "
                                                                   "(behind a reverse proxy)"))
    pi.add_argument("--behind-tls", action="store_true", help=tr("the screen is behind a TLS reverse proxy"))
    ps = s.add_parser("serve", help=tr("run the console in the foreground"))
    ps.add_argument("--listen", default=None)
    ps.add_argument("--ui", default=None)
    pq = s.add_parser("pair", help=tr("a one-time code to pair a server with this console"))
    pq.add_argument("--url", default=None)
    pse = s.add_parser("sessions", help=tr("who is logged into the screen; revoke"))
    pse.add_argument("--revoke", default=None, metavar="ID")
    pse.add_argument("--revoke-all", action="store_true")
    pc = s.add_parser("code", help=tr("a new code to log into the screen"))
    pc.add_argument("--reset", action="store_true")
    pk = s.add_parser("passkey", help=tr("a one-time code to add a passkey to the screen from your browser"))
    pk.add_argument("--list", action="store_true", help=tr("the passkeys enrolled"))
    pk.add_argument("--remove", type=int, default=None, metavar="N", help=tr("remove the passkey number N"))
    s.add_parser("password", help=tr("set the console key: with the 6-digit code, the other way into the screen"))
    pp = s.add_parser("person", help=tr("the persons of the console: each one with a passkey of their own"))
    pps = pp.add_subparsers(dest="person_cmd")
    ppa = pps.add_parser("add", help=tr("a one-time code for that person to add their passkey from their browser"))
    ppa.add_argument("name")
    pps.add_parser("list", help=tr("the persons and their passkeys"))
    ppr = pps.add_parser("remove", help=tr("their passkeys and their sessions go"))
    ppr.add_argument("name")
    pa = s.add_parser("actions", help=tr("on a protected server: accept actions from a console (with your word)"))
    pa.add_argument("state", choices=("on", "off"))
    pa.add_argument("--url", default=None, help=tr("which console (if this server has more than one)"))
    s.add_parser("status", help=tr("on a protected server: its consoles and whether they may act"))


def run(args: argparse.Namespace) -> int:
    cmd = getattr(args, "console_cmd", None) or "status"
    return {"init": _init, "serve": _serve, "pair": _pair, "sessions": _sessions, "code": _code,
            "passkey": _passkey, "password": _password, "actions": _actions, "status": _status,
            "person": _person}[cmd](args)


# ── el host de la consola ────────────────────────────────────────────────────
LOCK = "console-auth"   # el fichero .console-auth.lock del directorio de la consola: el mismo que toma su servidor (auth)


def _mark_shown(base: Path) -> None:
    """El código ya se enseñó: apuntado sobre lo que haya ahora en console.json, bajo su cerrojo."""
    with config.locked(LOCK, where=base):
        c = config.read_json(base / "console.json", {}) or {}
        c["shown"] = time.time()
        config.write_json(base / "console.json", c)


def ensure(base: Path, hosts: list[str] | None = None, behind_tls: bool | None = None) -> tuple[dict, bool]:
    """console.json en el directorio del testigo (0600). Lo crea con un secreto TOTP nuevo si no está. Devuelve
    (config, si se acaba de crear)."""
    path = base / "console.json"
    base.mkdir(parents=True, exist_ok=True)
    with config.locked(LOCK, where=base):   # la consola y `arx console …`: el mismo cerrojo, en su directorio
        c = config.read_json(path, {}) or {}
        created = not c.get("totp")
        if created:
            c = {"enabled": True, "totp": totp.new_secret(), "created": time.time(), "hosts": [], "behind_tls": False}
        if hosts:
            c["hosts"] = sorted({*c.get("hosts", []), *[h.strip() for h in hosts if h.strip()]})
        if behind_tls is not None and behind_tls:
            c["behind_tls"] = True
        c["enabled"] = True
        config.write_json(path, c)
        os.chmod(path, 0o600)
    return c, created


def show_code(c: dict) -> None:
    import socket
    uri = totp.uri(c["totp"], f"arx-console@{socket.gethostname()}")
    print(tr("Add this to your authenticator app (shown once). The code alone does not open the screen: it goes with "
             "the console key."))
    print(f"  {uri}")
    print(tr("  secret: {s}", s=c["totp"]))
    print(tr("  then choose how you get in:  arx console passkey  (a passkey: recommended)  ·  arx console password  "
             "(a key, used together with this code)"))


def serve(listen: str | None = None, ui: str | None = None, base: Path | None = None, ready=None) -> int:
    from arx.console import web
    from arx.modules import witness_server as ws
    base = base or ws.base_dir()
    c, created = ensure(base)
    if created and sys.stdout.isatty():   # bajo systemd, nunca: el secreto acabaría en el journal
        show_code(c)
        _mark_shown(base)
    elif created:
        print(tr("▸ console created: see its login code with  arx console init  (or a new one: arx console code "
                 "--reset)"), flush=True)

    def started(srv):
        ui_srv = web.start(srv.witness, base, ui)
        h, port = ui_srv.server_address[:2]
        print(tr("▸ Arx console screen on http://{h}:{p}  (from your computer: ssh -L {p}:127.0.0.1:{p} <this host>)",
                 h=h, p=port), flush=True)
        if ready is not None:
            ready(srv, ui_srv)
    return ws.serve(listen, base, ready=started)


def _serve(args) -> int:
    try:
        return serve(args.listen, args.ui)
    except ValueError as e:
        print(str(e))
        return 1


def _init(args) -> int:
    from arx.console import web
    from arx.modules import witness_server as ws
    try:
        web.parse_ui(args.ui)
    except ValueError as e:
        print(str(e))
        return 1
    rc = ws.install(args.listen, console_ui=args.ui or web.DEFAULT_UI)
    if rc != 0:
        return rc
    ws.publish_tier()               # con la licencia de este host (Business: más de 5 servidores)
    base = Path(ws.STATE)
    ws.drop_privileges(base)        # a partir de aquí, como el usuario de la consola: nada de root dentro
    for _ in range(60):             # el servicio crea console.json al arrancar
        if (base / "console.json").exists():
            break
        time.sleep(0.5)
    c, _created = ensure(base, args.host, args.behind_tls)
    if not c.get("shown"):
        show_code(c)
        _mark_shown(base)
    else:
        print(tr("The login code was already shown. A new one:  arx console code --reset"))
    print(tr("  screen: http://{ui}  (only on this host: ssh -L 8446:127.0.0.1:8446 <this host>)",
             ui=args.ui or web.DEFAULT_UI))
    if args.host or args.behind_tls:
        print(tr("  restart to apply the screen settings:  systemctl restart arx-witness"))
    print(tr("  next: arx console pair  (here) → arx witness add … (on each server)"))
    return 0


def _pair(args) -> int:
    from arx.modules import witness_server as ws
    ws.drop_privileges()
    return ws.print_pair(url_hint=args.url)


def _auth():
    from arx.console.auth import Auth
    from arx.modules import witness_server as ws
    ws.drop_privileges()
    return Auth(ws.base_dir())


def _sessions(args) -> int:
    a = _auth()
    if args.revoke_all or args.revoke:
        n = a.revoke(None if args.revoke_all else args.revoke)
        print(tr("✓ {n} session(s) closed.", n=n))
        return 0
    rows = a.list_sessions()
    if not rows:
        print(tr("Nobody is logged into the screen."))
        return 0
    for r in rows:
        print(f"  {r['sid']}  " + tr("since {a} · last seen {b} · {ua}",
                                      a=time.strftime("%Y-%m-%d %H:%M", time.localtime(r["created"])),
                                      b=time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last"])),
                                      ua=printable(r.get("agent") or "")[:60]))
    return 0


def _person(args) -> int:
    """0.1.3 (F5): a person of the console signs in with their own passkey (and its PIN, fingerprint or face): what they
    do there goes with their name, and each server decides it with the Arx account linked to «console:<name>»."""
    from arx.console.auth import PERSON_RE
    a = _auth()
    sub = getattr(args, "person_cmd", None) or "list"
    if sub == "list":
        ps = a.persons()
        if not ps:
            print(tr("No person yet:  arx console person add <name>"))
        for p in ps:
            n = sum(1 for k in a.passkeys() if k.get("person") == p)
            print(tr("  {p}: {n} passkey(s) · on each server:  sudo arx account channel console <account> --person {p}",
                     p=p, n=n))
        return 0
    if not PERSON_RE.fullmatch(args.name or ""):
        print(tr("A person's name is 2-32 characters: lowercase, digits, . - _ (it starts with a letter)."))
        return 1
    if sub == "remove":
        n = a.remove_person(args.name)
        print(tr("✓ {p}: {n} passkey(s) and their sessions removed.", p=args.name, n=n) if n
              else tr("{p} has no passkey here.", p=args.name))
        return 0 if n else 1
    code = a.enroll_code(person=args.name)
    print(tr("For {p}: open the console screen in the browser BY NAME, choose «Add a passkey» and type this code. It "
             "works once, for 15 minutes:", p=args.name))
    print(f"\n    {code}\n")
    print(tr("The passkey must ask for their PIN, fingerprint or face (user verification): that is its second factor. "
             "Then, on each server:  sudo arx account channel console <their account> --person {p}", p=args.name))
    return 0


def _passkey(args) -> int:
    """0.1.2 (01-M3): una passkey se da de alta desde el navegador con un código de un solo uso que sale aquí, en el
    host de la consola (quien puede ejecutar esto ya manda en ella)."""
    a = _auth()
    if args.list or args.remove is not None:
        if args.remove is not None:
            ok = a.remove_passkey(args.remove - 1)
            print(tr("✓ passkey removed.") if ok else tr("No passkey with that number:  arx console passkey --list"))
            return 0 if ok else 1
        keys = a.passkeys()
        if not keys:
            print(tr("No passkey yet:  arx console passkey"))
        for i, k in enumerate(keys, start=1):
            print(f"  {i}  {k.get('alg'):<6} {k.get('rp'):<24} " + tr("added {a} · {label}",
                  a=time.strftime("%Y-%m-%d", time.localtime(float(k.get("added") or 0))),
                  label=printable(k.get("label") or "—")[:40]))
        return 0
    code = a.enroll_code()
    print(tr("Open the console screen in your browser BY NAME (http://localhost:8446 through the SSH tunnel, or its "
             "https name; browsers refuse passkeys on an IP address), choose «Add a passkey» and type this code. It "
             "works once, for 15 minutes:"))
    print(f"\n    {code}\n")
    print(tr("The passkey must ask for your PIN, fingerprint or face (user verification): that is its second factor."))
    return 0


def _password(_args) -> int:
    """0.1.2 (01-M3): la clave de la consola. Con el código de 6 dígitos es la forma de entrar donde no hay passkeys."""
    a = _auth()
    for _ in range(3):
        k1 = config.read_word(tr("New console key (12-128 characters; a phrase is fine): "))
        if config.read_word(tr("Repeat it: ")) != k1:
            print("⚠ " + tr("they do not match"))
            continue
        if a.set_password(k1):
            print("⚠ " + tr("the console key needs 12 to 128 characters and cannot be one character repeated"))
            continue
        a.revoke(None)
        print(tr("✓ Console key set (every session was closed). You get in with it AND the 6-digit code of the console."))
        return 0
    return 1


def _code(args) -> int:
    from arx.modules import witness_server as ws
    if not args.reset:
        print(tr("The code is only shown when it is created. A new one (closes every session):  arx console code "
                 "--reset"))
        return 0
    ws.drop_privileges()
    base = ws.base_dir()
    with config.locked(LOCK, where=base):
        c = config.read_json(base / "console.json", {}) or {}
        if not c.get("enabled"):
            print(tr("There is no console here: arx console init"))
            return 1
        c["totp"], c["shown"] = totp.new_secret(), time.time()
        config.write_json(base / "console.json", c)
    _auth().revoke(None)
    show_code(c)
    return 0


# ── el servidor protegido ────────────────────────────────────────────────────
def _consoles(cfg: dict) -> list[dict]:
    return [t for t in ((cfg.get("witness") or {}).get("targets") or []) if t.get("console")]


def _actions(args) -> int:
    from arx.modules import response
    cfg = config.load_config_disk() or {}
    cons = _consoles(cfg)
    if not cons:
        print(tr("This server is not paired with any console (arx witness add …, with the code from the console)."))
        return 1
    if args.url:
        cons = [t for t in cons if t["url"] == args.url.rstrip("/")]
    if len(cons) != 1:
        print(tr("Say which console:  --url {u}", u=" | ".join(t["url"] for t in _consoles(cfg))))
        return 1
    url = cons[0]["url"]
    c = cfg.setdefault("console", {})
    allowed = [u for u in c.get("actions_from") or [] if u != url]
    if args.state == "on":
        if not _word(cfg, action="console actions"):
            return 1
        from arx import accounts
        sec = config.load_secrets()
        if accounts.exist():                       # rc14: los códigos son los de la cuenta ligada a la consola
            print(tr("The console acts as the account {a}: its codes and its permissions (change it with  "
                     "arx account channel console <account>).", a=accounts.channel_account("console")))
        elif not sec.get("telegram_totp"):          # el mismo código que en Telegram; si no hay, se crea
            sec["telegram_totp"] = totp.new_secret()
            config.save_secrets(sec)
            import socket
            print(tr("This server had no TOTP code: add it to your authenticator (it is also the Telegram one):"))
            print("  " + totp.uri(sec["telegram_totp"], f"arx@{socket.gethostname()}"))
        allowed.append(url)
    c["actions_from"] = allowed
    config.save_config(cfg)
    response.record({"kind": "console_actions", "sev": "info" if args.state == "off" else "med",
                     "detail": tr("actions from the console {u}: {s}", u=url, s=args.state)})
    print(tr("✓ actions from {u}: {s}. Undo, authorize and mute need this server's code; blocking an IP does not.",
             u=url, s=args.state) if args.state == "on" else tr("✓ actions from {u}: off.", u=url))
    return 0


def _status(_args=None) -> int:
    from arx.modules import witness
    cfg = config.load_config() or {}
    cons = _consoles(cfg)
    if not cons:
        print(tr("No console. On the console host: arx console init, then arx console pair; here: arx witness add …"))
        return 0
    by_url = {t.get("url"): t for t in witness.status().get("targets") or []}
    allowed = set(((cfg.get("console") or {}).get("actions_from") or []))
    for t in cons:
        ok = (by_url.get(t["url"]) or {}).get("last_ok")
        print(f"  {t['url']}  " + tr("actions: {a} · last beat delivered: {w}",
                                     a=tr("on") if t["url"] in allowed else tr("off"),
                                     w=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ok)) if ok else "—"))
    return 0


def _word(cfg: dict, action: str = "console") -> bool:
    """rc14: una cuenta con «configure», su clave y su código (sin cuentas todavía, la palabra de siempre)."""
    from arx import accounts
    return accounts.authorize("configure", action) is not None
