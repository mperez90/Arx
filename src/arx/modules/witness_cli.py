"""Arx · witness_cli: `arx witness …` y `arx log …` (W8, 0.1.0)

En el servidor protegido:
  arx witness add URL --pin SHA256 [--code-stdin]   un testigo nuevo (pide el código que da `arx witness pair` allí)
  arx witness remove URL|NOMBRE                    quitarlo (pide tu palabra: es aflojar)
  arx witness status                               testigos, último latido, cursor del registro, dead-man
  arx witness test                                 un latido ahora
  arx witness deadman URL [--fail URL] | --off     una URL a la que llamar en cada latido sano
  arx witness pause 30m [--reason …] | --end       vas a parar Arx: el testigo no avisa de su silencio (palabra)
  arx witness alerts [URL|telegram|test|off]       por dónde te avisa el relevo si este servidor calla
  arx witness life [NODO.CLAVE]                    lo que el relevo vio de este servidor (o de otro, con su enlace)
En el testigo:
  arx witness install [--listen IP:PUERTO]         como servicio, sin root
  arx witness serve [--listen IP:PUERTO]           en primer plano
  arx witness pair [--url URL]                     un código de un solo uso para emparejar
  arx witness agents                               los servidores que vigila
  arx witness verify SERVIDOR                      su copia del registro, desde el ancla
  arx witness port-ok SERVIDOR PUERTO [--remove]   un puerto que contesta desde fuera y es tuyo (un reenvío)
  arx witness echo on|off|status [--port SVC=N]    escuchar los cebos con un nombre de tu dominio (ownecho)
  arx witness isolate SERVIDOR --hetzner ID --keep RED [--witness-ip IP] [--auto] --token-stdin
                                                   aislarlo desde el proveedor ante un rootkit (--now, --undo, --off)
  arx witness audit SERVIDOR [--disk RUTA]         su disco, leído desde aquí, contra lo que dice de sí mismo (--fetch,
                                                   --hetzner, --weekly, --auto, --now, --reboot, --off)
El registro:
  arx log verify [--anchor ID:ÉPOCA:LLAVE] [--file F]
  arx log anchor                                   la llave de ahora, para guardarla fuera del servidor
"""
from __future__ import annotations

import argparse
import time
import json
import re

from arx import config
from arx.i18n import tr
from arx.redact import printable


def register(sub) -> None:
    p = sub.add_parser("witness", help=tr("external witness: someone outside notices if Arx is stopped, frozen or "
                                          "its log is touched"))
    s = p.add_subparsers(dest="witness_cmd")
    pa = s.add_parser("add", help=tr("pair this server with a witness (code from `arx witness pair` there)"))
    pa.add_argument("url")
    pa.add_argument("--pin", required=True, help=tr("sha256 of the witness certificate"))
    pa.add_argument("--code-stdin", dest="code_stdin", action="store_true",
                    help=tr("read the one-time pairing code from standard input (without it, it is asked, not shown)"))
    pa.add_argument("--name", default=None)
    pa.add_argument("--key", default=None, help=tr("the witness's own public key (printed by arx witness pair)"))
    pr = s.add_parser("remove", help=tr("stop sending to a witness (asks for your word)"))
    pr.add_argument("which", help=tr("URL or name"))
    s.add_parser("status", help=tr("witnesses, last beat, log cursor, dead-man"))
    s.add_parser("test", help=tr("send a beat now"))
    pd = s.add_parser("deadman", help=tr("a URL called on every healthy beat (healthchecks.io, Uptime Kuma…)"))
    pd.add_argument("url", nargs="?")
    pd.add_argument("--fail", default=None, help=tr("URL called instead when the guard is stuck"))
    pd.add_argument("--off", action="store_true")
    pp = s.add_parser("pause", help=tr("you are going to stop Arx: the witness does not alert on its silence "
                                       "(asks for your word; at most 24 h)"))
    pp.add_argument("duration", nargs="?", help="30m, 2h, 1d")
    pp.add_argument("--reason", default="")
    pp.add_argument("--end", action="store_true")
    al = s.add_parser("alerts", help=tr("where the Arx network relay tells you that this server went silent: an https URL "
                                        "(webhook, ntfy, healthchecks), telegram, test or off"))
    al.add_argument("what", nargs="?", default=None, metavar="URL|telegram|test|off")
    al.add_argument("--type", dest="url_type", default=None, choices=("webhook", "ntfy", "healthchecks"),
                    help=tr("what the URL is (without it, Arx tells by its address)"))
    lf = s.add_parser("life", help=tr("what the Arx network relay saw of this server from outside, or of another one with "
                                      "its link"))
    lf.add_argument("link", nargs="?", default=None, metavar="NODE.KEY")
    pi = s.add_parser("install", help=tr("install the witness here as a service (no root, its own user)"))
    pi.add_argument("--listen", default=None, help="IP:PORT (0.0.0.0:8445)")
    ps = s.add_parser("serve", help=tr("run the witness in the foreground"))
    ps.add_argument("--listen", default=None, help="IP:PORT (0.0.0.0:8445)")
    pq = s.add_parser("pair", help=tr("a one-time code to pair a server with this witness"))
    pq.add_argument("--url", default=None, help=tr("the address servers use to reach this witness"))
    s.add_parser("agents", help=tr("the servers this witness watches"))
    pv = s.add_parser("verify", help=tr("verify this witness's copy of a server's log, from its anchor"))
    pv.add_argument("server", help=tr("host name or agent id"))
    po = s.add_parser("port-ok", help=tr("a port that answers from outside and is yours (forwarded to another "
                                         "machine): stop alerting on it"))
    po.add_argument("server", help=tr("host name or agent id"))
    po.add_argument("port", type=int)
    po.add_argument("--remove", action="store_true")
    pn = s.add_parser("nat-ok", help=tr("the public address of a server behind a NAT is yours: look from outside which of its "
                                        "ports lead to that server"))
    pn.add_argument("server", help=tr("host name or agent id"))
    pn.add_argument("--remove", action="store_true")
    pe = s.add_parser("echo", help=tr("listen here for the baits that carry a name of your domain (arx canaries own-zone, "
                                      "on each server)"))
    pe.add_argument("what", nargs="?", choices=("on", "off", "status"), default="status")
    pe.add_argument("--port", action="append", default=[], metavar="SERVICE=PORT|off",
                    help=tr("another port for a service (pg, es, s3, kube, npm, git), or off; repeat for several"))
    pz = s.add_parser("isolate", help=tr("isolate a server from its provider when it reports a kernel rootkit (only "
                                         "management in, forensic snapshot): set up, --now, --undo, --off"))
    pz.add_argument("server", help=tr("host name or agent id"))
    pz.add_argument("--hetzner", type=int, metavar="SERVER_ID", help=tr("its Hetzner Cloud server id"))
    pz.add_argument("--keep", action="append", default=[], metavar="CIDR",
                    help=tr("networks that keep SSH while isolated (yours); repeat for several"))
    pz.add_argument("--witness-ip", action="append", default=[], metavar="IP",
                    help=tr("this witness's address as the server reaches it (its beat keeps going)"))
    pz.add_argument("--witness-port", type=int, default=8445)
    pz.add_argument("--auto", action="store_true", help=tr("isolate on its own (default: alert with the command)"))
    pz.add_argument("--token-stdin", action="store_true", help=tr("read the provider token from standard input"))
    pz.add_argument("--now", action="store_true")
    pz.add_argument("--undo", action="store_true")
    pz.add_argument("--off", action="store_true")
    from arx.modules import coldcli
    coldcli.register(s)

    lg = sub.add_parser("log", help=tr("the sealed incident log: verify it, or keep its anchor off the server"))
    ls = lg.add_subparsers(dest="log_cmd")
    lv = ls.add_parser("verify", help=tr("check the chain and the seals of incidents.jsonl"))
    lv.add_argument("--anchor", default=None, help="ID:EPOCH:KEY (arx log anchor)")
    lv.add_argument("--file", default=None)
    lv.add_argument("--public", default=None, metavar="ID:PUBKEY",
                    help=tr("check the public seal from the start of the chain, with its published public key"))
    la = ls.add_parser("anchor", help=tr("the current key with its epoch: write it down off this server"))
    la.add_argument("--public", action="store_true",
                    help=tr("the public key the chain started with (safe to share) and where it is anchored"))


def _isolate(ws, args) -> int:
    import sys
    from arx.modules import isolate
    a = ws.find_agent(args.server)
    if a is None:
        print(tr("No single server with that name or id (arx witness agents)."))
        return 1
    base, aid, host = ws.base_dir(), a["id"], printable(a.get("host") or a["id"])[:40]
    try:
        if args.token_stdin:
            tok = (sys.stdin.readline() or "").strip()
            if len(tok) < 20:
                print(tr("That does not look like an API key. Nothing changed."))
                return 1
            isolate.set_token(base, tok)
        if args.hetzner:
            e = isolate.configure(base, aid, args.hetzner, args.keep, args.witness_ip, args.witness_port, args.auto)
            print(tr("✓ {host}: isolation from Hetzner ready ({mode}); SSH kept from {keep}", host=host,
                     mode=tr("automatic") if e["mode"] == "auto" else tr("asks first"), keep=", ".join(e["keep"])))
            if not isolate.token(base):
                print(tr("  It still needs the provider token:  arx witness isolate {host} --token-stdin < token",
                         host=host))
        if args.now:
            rec = isolate.isolate(base, aid, host, tr("by hand, from the witness"))
            print(tr("✓ {host} isolated: firewall {fw}, {n} other(s) removed, snapshot {snap}. Undo: arx witness "
                     "isolate {host} --undo", host=host, fw=rec.get("firewall"), n=len(rec.get("removed") or []),
                     snap=rec.get("snapshot") or "-"))
        if args.undo:
            rec = isolate.undo(base, aid)
            print(tr("✓ {host}: its firewalls are back and the isolation firewall {fw} is gone (the snapshot stays)",
                     host=host, fw=rec.get("firewall")))
        if args.off:
            if not isolate.forget(base, aid):
                print(tr("It is isolated now: undo it first (--undo)."))
                return 1
            print(tr("✓ {host}: no isolation from the provider", host=host))
        if not (args.token_stdin or args.hetzner or args.now or args.undo or args.off):
            e = isolate.load(base).get(aid)
            print(json.dumps(e, indent=1) if e else tr("No isolation configured for {host}.", host=host))
    except (isolate.IsolateError, ValueError) as err:
        print(tr("Could not: {e}", e=printable(err)[:300]))
        return 1
    return 0


def _word(cfg: dict, perm: str = "configure", *, action: str) -> bool:
    """rc14: una cuenta con el permiso, su clave y su código (sin cuentas todavía, la palabra de siempre). 0.1.2
    (gatesign): lo que el gate necesita para firmar por esta orden (su pase, o la palabra) queda para este proceso.
    `action`, siempre: la orden entera, que es la que se apunta y la que dice qué claves avala (selfprotect.OP_KEYS)."""
    from arx import accounts
    from arx.modules import gatesign
    creds = accounts.authorize_creds(perm, action)
    if creds is None:
        return False
    gatesign.set_auth(creds.gate)
    return True


def parse_duration(text: str | None) -> int | None:
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", str(text or ""))
    if not m:
        return None
    return int(m.group(1)) * {"": 60, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _ago(t) -> str:
    import time
    if not isinstance(t, (int, float)):
        return tr("never")
    return tr("{s} s ago", s=int(time.time() - t))


LINK_MIN = 15                 # lo que vale el enlace de Telegram (CODE_TTL_S del relevo)
_WAIT_LIFE_S = 90             # un servicio recién arrancado: su primer latido de vida tarda unos segundos


def _why(status: int, out: dict) -> str:
    """Por qué el relevo no hizo lo que se le pidió, en palabras."""
    err = str(out.get("error") or status)
    return {"disabled": tr("the relay is off here (sudo arx config set log.public_anchor true)"),
            "alerts off": tr("this relay does not send alerts"),
            "telegram off": tr("this relay has no Telegram bot: give it an https URL (ntfy, healthchecks, a webhook)"),
            "no life yet": tr("the relay has not heard this server yet: start Arx (sudo arx service install) and repeat it "
                              "in a minute"),
            "no channel": tr("there is no channel yet: arx witness alerts <https URL> | telegram"),
            "channel": tr("that address did not take the test message: nothing was changed"),
            "url": tr("that address is not valid: it must be a public https URL"),
            "not found": tr("the relay does not know that server, or the link is not its own"),
            "link": tr("this server has no link yet (Arx sends its first beat within a minute of starting)"),
            "quota": tr("too many changes today: repeat it tomorrow")}.get(err, printable(err)[:120])


def relay_alerts(what: str | None, url_type: str | None = None, wait_s: float = 0) -> int:
    """El canal por el que el relevo avisa. `wait_s`: cuánto esperar a que oiga a este servidor por primera vez."""
    from arx.i18n import lang
    from arx.modules import extanchor
    import socket
    st = extanchor.status()
    if what is None:
        if not st["enabled"]:
            print("  " + _why(0, {"error": "disabled"}))
            return 1
        print(tr("  if this server goes silent, the relay tells you:  {v}",
                 v=tr("yes, there is a channel") if st["life"].get("alerts") else tr("no, it has no channel yet")))
        got = extanchor.offers()
        ways = [tr("an https URL (webhook, ntfy, healthchecks)")] + (["telegram"] if got and got["telegram"] else [])
        print(tr("  it can use:  {v}", v=", ".join(ways)) if got and got["alerts"]
              else "  " + (_why(0, {"error": "alerts off"}) if got else tr("the relay does not answer now")))
        return 0
    if what not in ("telegram", "test", "off") and not re.match(r"https://", what):
        print(tr("Say an https URL, telegram, test or off."))
        return 1
    if not st["enabled"]:
        print("  " + _why(0, {"error": "disabled"}))
        return 1
    if not _word(config.load_config() or {}, action="witness alerts"):
        return 1
    if wait_s and not st["life"].get("at"):
        print(tr("  waiting for the relay to hear this server for the first time…"))
        end = time.monotonic() + wait_s
        while time.monotonic() < end and not extanchor.status()["life"].get("at"):
            time.sleep(2)
    extra = {"name": socket.gethostname()[:60], "lang": lang()} if what not in ("test", "off") else {}
    if what in ("telegram", "test", "off"):
        status, out = extanchor.alerts(what, **extra)
    else:
        status, out = extanchor.alerts("url", url=what, **extra, **({"type": url_type} if url_type else {}))
    if status != 200 or not out.get("ok"):
        print("  ✗ " + _why(status, out))
        return 1
    if what == "telegram":
        print(tr("  Open this link and press Start (it works once, for {m} minutes):", m=LINK_MIN))
        print("    " + printable(out.get("link"))[:200])
        print(tr("  The bot answers you there; check it afterwards with:  arx witness alerts test"))
    elif what == "off":
        print(tr("✓ The relay will not alert you about this server any more."))
    elif what == "test" and not out.get("sent"):
        print("  ✗ " + tr("the channel did not take the message: set it again (arx witness alerts <https URL>)"))
        return 1
    else:
        print(tr("✓ Test message sent. If this server goes silent, the relay tells you there."))
    return 0


def relay_line() -> str:
    """Una línea para `arx status` y `arx witness status`: el testigo que viene de serie."""
    from arx.modules import extanchor
    st = extanchor.status()
    if not st["enabled"]:
        return tr("off (log.public_anchor)")
    at = st["life"].get("at")
    if not at:
        return tr("not heard from outside yet")
    return (tr("last beat {ago} · tells you if this server goes silent", ago=_ago(at)) if st["life"].get("alerts") else
            tr("last beat {ago} · no channel to tell you (arx witness alerts)", ago=_ago(at)))


def _life(which: str | None) -> int:
    """Lo que el relevo vio, con la hora de aquí."""
    from arx.modules import extanchor, life
    status, out = extanchor.view(which)
    if status != 200 or not out.get("ok"):
        print("  ✗ " + _why(status, out))
        return 1
    num = lambda k: out[k] if type(out.get(k)) is int else 0  # noqa: E731
    print(tr("\n▸ Seen from outside by the Arx network relay"))
    print(tr("  last beat      {ago} ({at}) · one every {m} min", ago=_ago(num("seen")), at=life.clock(num("seen")),
             m=max(1, num("every") // 60)))
    bye = out.get("bye") if isinstance(out.get("bye"), dict) else None
    if num("quiet"):
        print("  ⚠ " + tr("silent since {a}", a=life.clock(num("seen"))))
    elif bye:
        print(tr("  announced      {why}", why=printable(life.why_words(str(bye.get("why"))))))
    print(tr("  alerts         {v}", v=tr("yes, there is a channel") if out.get("alerts") else
             tr("no channel (arx witness alerts)")))
    for e in [x for x in out.get("events") or [] if isinstance(x, dict)][-16:]:
        mark = {"crit": "✗", "high": "✗", "med": "⚠"}.get(str(e.get("sev")), "·")
        print(f"  {mark} " + printable(life.words(e))[:300])
    if which is None and (mine := extanchor.link()):
        print(tr("  from another machine:  arx witness life {link}", link=mine))
    print()
    return 0


def run(args: argparse.Namespace) -> int:
    from arx.modules import witness
    witness.set_source("cli")   # los latidos de la CLI llevan su cuenta y el testigo no los toma por el servicio
    cmd = getattr(args, "witness_cmd", None) or "status"
    if cmd in ("install", "serve", "pair", "agents", "verify", "port-ok", "nat-ok", "isolate", "audit", "echo"):
        from arx.modules import witness_server as ws
        if cmd == "audit":               # reparte los permisos ella misma: leer un disco pide los de root
            from arx.modules import coldcli
            return coldcli.run(args)
        if cmd == "echo" and args.what == "on":   # antes de bajar: la línea base de este host es de root
            from arx.modules import ownecho, witness_echo
            for p in {**ownecho.PORTS, **(witness_echo.parse_ports(args.port) or {})}.values():
                if p:
                    ws._accept_own_port(p)
        if cmd in ("pair", "agents", "verify", "port-ok", "nat-ok", "isolate", "echo"):
            ws.drop_privileges()   # root nunca toca el directorio de otro usuario (revisión de seguridad, fase 3)
        if cmd == "isolate":
            return _isolate(ws, args)
        if cmd == "echo":
            from arx.modules import witness_echo
            return witness_echo.run_cli(ws.base_dir(), args.what, args.port)
        if cmd == "port-ok":
            host = ws.set_port_ok(args.server, args.port, args.remove)
            if host is None:
                print(tr("No single server with that name or id (arx witness agents), or the port is not valid."))
                return 1
            print(tr("✓ {host}: port {p} no longer alerts from outside", host=printable(host)[:40], p=args.port)
                  if not args.remove else tr("✓ {host}: port {p} alerts again", host=printable(host)[:40],
                                             p=args.port))
            return 0
        if cmd == "nat-ok":
            host = ws.set_nat_ok(args.server, args.remove)
            if host is None:
                print(tr("No single server with that name or id (arx witness agents)."))
                return 1
            print(tr("✓ {host}: this witness looks from outside which public ports lead to it", host=printable(host)[:40])
                  if not args.remove else tr("✓ {host}: no longer looked at from outside", host=printable(host)[:40]))
            return 0
        if cmd == "install":
            return ws.install(args.listen)
        if cmd == "serve":
            return ws.serve(args.listen)
        if cmd == "pair":
            return ws.print_pair(url_hint=args.url)
        if cmd == "agents":
            return ws.print_agents()
        rep = ws.Witness(quiet=True).verify_copy(args.server)
        return _print_verify(rep)
    if cmd == "add":
        if not _word(config.load_config() or {}, action="witness add"):
            return 1
        code = config.read_secret(tr("One-time pairing code (shown as ***): "), getattr(args, "code_stdin", False))
        if not code:
            print(tr("No pairing code: run  arx witness pair  on the witness and type the code it prints."))
            return 1
        r = witness.pair(args.url, args.pin, code, args.name, wkey=getattr(args, "key", None))
        if r.get("ok"):
            print(tr("✓ Paired. The witness now receives this server's beat every minute and its incident log as "
                     "it is written."))
            print(tr("  agent id: {a}", a=r["agent"]))
            if r.get("warning"):
                print("  ⚠ " + str(r["warning"]))
            seen = r.get("seen") or {}
            if seen.get("verdict") == "reinstalled":
                print(tr("  ⓘ the witness saw the previous Arx of this server removed with a permit: self-protection "
                         "now reports a reinstall (high), not an unchecked earlier installation"))
            elif isinstance(seen.get("seen"), dict) and seen.get("checked"):
                was = seen["seen"]
                print(tr("  ⓘ the witness watched an earlier Arx of this server: {status}{permit}",
                         status=printable(str(was.get("status") or "?"))[:20],
                         permit=tr(", removed with a permit") if was.get("permit") is True else ""))
            elif isinstance(seen.get("seen"), dict):
                print(tr("  ⚠ the witness says it watched an earlier Arx of this server, but the gate did not accept "
                         "its signature ({why})", why=printable(str(seen.get("why") or "?"))[:40]))
            return 0
        print(tr("Could not pair: {e}", e=printable(r.get("error"))))
        return 1
    cfg = config.load_config() or {}   # para decidir (pause, test: los testigos en vigor); para editar, el fichero
    if cmd == "remove":
        if not _word(cfg, action="witness remove"):
            return 1
        ok = witness.remove(args.which)
        print(tr("✓ Witness removed (it was told).") if ok else tr("No witness with that URL or name."))
        return 0 if ok else 1
    if cmd == "alerts":
        return relay_alerts(args.what, args.url_type)
    if cmd == "life":
        return _life(args.link)
    if cmd == "deadman":
        if (args.off or args.url) and not _word(config.load_config() or {}, action="witness deadman"):
            return 1   # la cuenta, antes del cerrojo
        with config.locked():
            c = config.load_config_disk() or {}
            w = c.setdefault("witness", {})
            if args.off:
                w.pop("deadman_url", None)
                w.pop("deadman_fail_url", None)
            elif args.url:
                if not re.match(r"^https?://", args.url):
                    print(tr("The dead-man URL must be http(s)."))
                    return 1
                w["deadman_url"] = args.url
                if args.fail:
                    w["deadman_fail_url"] = args.fail
            else:
                print(tr("dead-man: {v}", v=printable(w.get("deadman_url") or tr("none"))))
                return 0
            from arx.modules import config_cli
            ok, why = config_cli.official_save(c, "witness deadman", asked=True)
        if not ok:
            print("⛔ " + why)
            return 1
        print(tr("✓ Dead-man URL off.") if args.off else tr("✓ Dead-man URL set: it is called on every healthy beat."))
        return 0
    if cmd == "pause":
        if args.end:
            witness.end_pause()
            print(tr("✓ Pause ended."))
            return 0
        secs = parse_duration(args.duration)
        if not secs:
            print(tr("Say how long: arx witness pause 30m (s, m, h, d; at most 24 h)."))
            return 1
        if not _word(cfg, "maintain", action="witness pause"):
            return 1
        p = witness.set_pause(secs, args.reason)
        witness.beat_once(cfg)  # que el testigo lo sepa ya, no al minuto
        from datetime import datetime, timezone
        until = datetime.fromtimestamp(p["until"], timezone.utc).isoformat(timespec="minutes")
        print(tr("✓ Paused until {until} UTC. Every witness has been told (and tells you, in case it wasn't you).",
                 until=until))
        return 0
    if cmd == "test":
        if witness.settings(cfg)["targets"] and not _word(cfg, "maintain", action="witness test"):
            return 1
        res = witness.beat_once(cfg)
        if not res:
            print(tr("No witness and no dead-man URL configured (arx witness add …)."))
            return 1
        bad = 0
        for url, r in res.items():
            ok = not r.get("last_error") and (r.get("ok", True))
            bad += not ok
            print(("  ✓ " if ok else "  ✗ ") + printable(url) + ("" if ok else "  " + printable(r.get("last_error"))))
        return 1 if bad else 0
    from arx.modules import natmap
    st = witness.status()
    print(tr("\n▸ Arx: external witness"))
    if not st["targets"]:
        print(tr("  witnesses      none: add one and another machine also tells you if Arx stops (arx witness add)"))
    for t in st["targets"]:
        state = tr("✓ ok") if not t.get("last_error") else "✗ " + printable(t.get("last_error"))[:120]
        print(f"  {printable(t.get('name') or t['url'])[:40]:40} {state}")
        print(tr("      last beat accepted {ago} · log sent up to seq {seq} · {n} lines in total",
                 ago=_ago(t.get("last_ok")), seq=t.get("seq"), n=t.get("shipped", 0)))
        for note in t.get("notes") or []:
            print(f"      · {printable(note)[:160]}")
        if (nat := natmap.told(t)):
            print(f"      {nat}")
    print("  " + tr("relay          {v}", v=relay_line()))
    dm = st["deadman"]
    print(tr("  dead-man       {v}", v=(tr("on · last call {ago} ({ok})", ago=_ago(dm.get("at")),
                                           ok="ok" if dm.get("ok") else tr("failed"))
                                        if dm.get("url") else tr("off"))))
    if st["pause"]:
        from datetime import datetime, timezone
        print(tr("  pause          until {u} UTC ({r})",
                 u=datetime.fromtimestamp(st["pause"]["until"], timezone.utc).isoformat(timespec="minutes"),
                 r=printable(st["pause"]["reason"] or "—")))
    ch = st["chain"]
    print(tr("  incident log   sealed chain {id} · {n} lines · epoch {ep}", id=str(ch.get("id") or "—")[:12],
             n=(ch.get("seq") or 0) + 1 if ch else 0, ep=ch.get("ep")) if ch else tr("  incident log   not sealed yet"))
    print()
    return 0


def _print_verify(rep: dict) -> int:
    ok = rep.get("ok")
    print(tr("\n▸ Arx: incident log check"))
    print(tr("  lines {n} · sealed {s} · from before the chain {l} · unsealed {u}", n=rep.get("lines", 0),
             s=rep.get("sealed", 0), l=rep.get("legacy", 0), u=rep.get("unsealed", 0)))
    print(tr("  seals checked {ok} · not checkable without an earlier key {un}", ok=rep.get("mac_ok", 0),
             un=rep.get("mac_unverifiable", 0)))
    line = rep.get("per_line") or {}
    if line.get("from_seq") is not None:   # 0.1.3 (fsseal)
        print(tr("  lines with their own seal: from {seq} on · checked with the anchor {ok}", seq=line["from_seq"],
                 ok=line.get("checked", 0)))
    for note in [x for x in line.get("notes") or [] if x.get("lost")][-5:]:
        print(tr("  ⓘ line {seq} says that {n} line(s) before it were sealed and never written (a write that was cut)",
                 seq=note["seq"], n=note["lost"]))
    files = rep.get("files") or []
    if len(files) > 1:
        print(tr("  files {n}: {first} … {last}", n=len(files), first=files[0], last=files[-1]))
    if rep.get("waiting"):
        print(tr("  ⓘ {n} line(s) at the end, written by other Arx commands, wait for the guardian to seal them (within "
                 "a minute)", n=rep["waiting"]))
    if rep.get("anchor_note"):
        print("  ✗ " + printable(rep["anchor_note"]))
    if rep.get("continued_from"):
        print(tr("  starts in the middle of the chain: it continues {name} (no longer on this server)",
                 name=printable((rep["continued_from"] or {}).get("file") or "?")))
    if rep.get("missing"):   # R-N1: siempre, también con ✓: lo que el servidor ya no tiene solo lo prueba el testigo
        print("  ⓘ " + printable(rep["missing"].get("note") or ""))
    for t in rep.get("tampers") or []:
        print(tr("  ⚠ line {line}: Arx noted: {d}", line=t.get("line"), d=printable(t.get("detail"))[:200]))
    for p in (rep.get("problems") or [])[:30]:
        where = f"{p['file']}:" if p.get("file") else ""
        print(tr("  ✗ line {line}: {what}", line=f"{where}{p.get('line')}", what=printable(p.get("what"))))
    for r in (rep.get("repaired") or [])[:30]:   # B3: dicho en claro, también con ✓
        where = f"{r['file']}:" if r.get("file") else ""
        print(tr("  ⓘ line {line}: its public seal certificate had left out {n} line(s) (seq {seqs}) that another "
                 "version of Arx wrote; the certificate of line {by} names them, signed: certified from there",
                 line=f"{where}{r.get('line')}", n=len(r.get("omitted") or []),
                 seqs=", ".join(str(q) for q in (r.get("omitted") or [])[:12]), by=r.get("by_line")))
    if ok:
        print(tr("  ✓ the chain is intact") + ("" if rep.get("anchored") else
                                                tr(" (with an anchor from off the server, the seals of every "
                                                   "epoch are checked too: arx log verify --anchor …)")))
    print()
    return 0 if ok else 1


def run_log(args: argparse.Namespace) -> int:
    from pathlib import Path

    from arx.modules import logchain, response
    cmd = getattr(args, "log_cmd", None) or "verify"
    if cmd == "anchor" and getattr(args, "public", False) is True:
        return _public_anchor()
    if cmd == "anchor":
        if not _word(config.load_config() or {}, action="log anchor"):
            return 1
        a = logchain.anchor()
        if not a:
            print(tr("The incident log is not sealed yet (it starts with the next incident)."))
            return 1
        print(tr("Anchor of the incident log (epoch {ep}, line {seq}):", ep=a["ep"], seq=a["seq"]))
        print(f"  {logchain.format_anchor({**a, 'fs': None})}")
        if a.get("fs"):   # 0.1.3 (fsseal)
            print(tr("The same anchor with the key of every line (long: for a password manager). It also checks each "
                     "line on its own:"))
            print(f"  {logchain.format_anchor(a)}")
        print(tr("Keep it OFF this server (a password manager, paper). With it, arx log verify --anchor checks every "
                 "seal written from now on; whoever takes this server later cannot forge them. Anyone who reads it "
                 "can forge the current hour's lines: do not paste it in a chat."))
        return 0
    # `arx log` a secas es `arx log verify`: sin el subcomando, argparse no define --anchor ni --file (B103, 0.1.0).
    anchor_arg = getattr(args, "anchor", None)
    file_arg = getattr(args, "file", None)
    anchor = None
    if anchor_arg:
        anchor = logchain.parse_anchor(anchor_arg)
        if anchor is None:
            print(tr("The anchor is ID:EPOCH:KEY (as printed by arx log anchor)."))
            return 1
    path = Path(file_arg) if file_arg else response._incidents_path()
    pub_arg = getattr(args, "public", None)
    if isinstance(pub_arg, str) and pub_arg:
        # revisión A6: --public comprueba el sello público Y la cadena entera (sellos HMAC, final, ficheros apartados)
        code = _verify_public(path, pub_arg)
        rep = logchain.verify(path, anchor_key=anchor, local=not file_arg, history=not file_arg)
        return max(code, _print_verify(rep))
    # 0.1.2 (04-M9): el registro de este servidor, con los ficheros apartados por la rotación, como una sola cadena
    rep = logchain.verify(path, anchor_key=anchor, local=not file_arg, history=not file_arg)
    return _print_verify(rep)


def _public_anchor() -> int:
    """0.1.2 · lim-confianza (L3-2): la pública con la que empezó el sello público, para apuntarla o compartirla."""
    from arx.modules import extanchor, logchain
    a = logchain.public_anchor()
    if not a:
        print(tr("The incident log has no public seal yet (it starts with the next incident, or within the hour)."))
        return 1
    print(tr("Public seal of the incident log (since line {seq}):", seq=a.get("pk0_seq")))
    print(f"  {a['id']}:{a['pk0']}")
    st = extanchor.status()
    if st.get("anchored"):
        print(tr("  ✓ anchored off this server by the Arx network relay (received {t})",
                 t=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(int(st.get("rx_at") or 0)))))
    elif not st.get("enabled"):
        print(tr("  ⓘ the public anchor is off (log.public_anchor): keep this line off the server yourself"))
    else:
        print(tr("  ⓘ not anchored off this server yet: Arx keeps trying"))
    print(tr("It is safe to share: it lets anyone check the log, it does not let anyone write it. With it:  "
             "arx log verify --public ID:KEY"))
    return 0


def _verify_public(path, arg: str) -> int:
    from arx.modules import logchain
    chain_id, _, pk = str(arg).partition(":")
    if len(chain_id) != 32 or len(pk) != 64:
        print(tr("The public anchor is ID:KEY (as printed by arx log anchor --public)."))
        return 1
    rep = logchain.verify_public(path, pk0=pk.lower(), chain_id=chain_id.lower())
    print(tr("\n▸ Arx: public seal of the incident log"))
    if rep.get("id") and rep["id"] != chain_id.lower():
        print(tr("  ✗ this log is another chain ({id}): it started over after that key was published",
                 id=rep["id"]))
        return 1
    if rep.get("restarts"):
        print(tr("  ✗ the seal key was lost {n} time(s): from each of those points only Arx's word backs it",
                 n=rep["restarts"]))
    if not rep.get("ok"):
        print(tr("  ✗ line {seq}: {why}", seq=rep.get("broken"), why=printable(rep.get("why") or "")))
        return 1
    print(tr("  ✓ certified from line {a} to line {b}; {n} newer line(s) wait for their certificate (seconds if "
             "serious, minutes otherwise)", a=rep.get("from_seq"), b=rep.get("certified_to"), n=rep.get("after", 0)))
    return 0
