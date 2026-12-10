"""Arx · witness_cli: `arx witness …` y `arx log …` (W8, 0.1.0)

En el servidor protegido:
  arx witness add URL --pin SHA256 --code CÓDIGO   un testigo nuevo (el código lo da `arx witness pair` allí)
  arx witness remove URL|NOMBRE                    quitarlo (pide tu palabra: es aflojar)
  arx witness status                               testigos, último latido, cursor del registro, dead-man
  arx witness test                                 un latido ahora
  arx witness deadman URL [--fail URL] | --off     una URL a la que llamar en cada latido sano
  arx witness pause 30m [--reason …] | --end       vas a parar Arx: el testigo no avisa de su silencio (palabra)
En el testigo:
  arx witness install [--listen IP:PUERTO]         como servicio, sin root
  arx witness serve [--listen IP:PUERTO]           en primer plano
  arx witness pair [--url URL]                     un código de un solo uso para emparejar
  arx witness agents                               los servidores que vigila
  arx witness verify SERVIDOR                      su copia del registro, desde el ancla
  arx witness port-ok SERVIDOR PUERTO [--remove]   un puerto que contesta desde fuera y es tuyo (un reenvío)
El registro:
  arx log verify [--anchor ID:ÉPOCA:LLAVE] [--file F]
  arx log anchor                                   la llave de ahora, para guardarla fuera del servidor
"""
from __future__ import annotations

import argparse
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
    pa.add_argument("--code", required=True, help=tr("one-time pairing code"))
    pa.add_argument("--name", default=None)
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
    pi = s.add_parser("install", help=tr("install the witness here as a service (no root, its own user)"))
    pi.add_argument("--listen", default=None, help="IP:PORT (0.0.0.0:8445)")
    ps = s.add_parser("serve", help=tr("run the witness in the foreground"))
    ps.add_argument("--listen", default=None, help="IP:PORT (0.0.0.0:8445)")
    pq = s.add_parser("pair", help=tr("a one-time code to pair a server with this witness"))
    pq.add_argument("--url", default=None, help=tr("the address servers use to reach this witness"))
    s.add_parser("agents", help=tr("the servers this witness watches"))
    pv = s.add_parser("verify", help=tr("verify this witness's copy of a server's log, from its anchor"))
    pv.add_argument("server", help=tr("host name or agent id"))
    po = s.add_parser("port-ok", help=tr("a port that answers from outside and is yours (forwarded somewhere the "
                                         "server cannot see): stop alerting on it"))
    po.add_argument("server", help=tr("host name or agent id"))
    po.add_argument("port", type=int)
    po.add_argument("--remove", action="store_true")

    lg = sub.add_parser("log", help=tr("the sealed incident log: verify it, or keep its anchor off the server"))
    ls = lg.add_subparsers(dest="log_cmd")
    lv = ls.add_parser("verify", help=tr("check the chain and the seals of incidents.jsonl"))
    lv.add_argument("--anchor", default=None, help="ID:EPOCH:KEY (arx log anchor)")
    lv.add_argument("--file", default=None)
    ls.add_parser("anchor", help=tr("the current key with its epoch: write it down off this server"))


def _word(cfg: dict) -> bool:
    if not cfg.get("auth_word"):
        print(tr("No authorization word configured. Run:  arx setup"))
        return False
    word = config.read_word(tr("Authorization word: "))
    if not config.verify_word(word, cfg.get("auth_word", {})):
        print(tr("Wrong word. Nothing changed."))
        return False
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


def run(args: argparse.Namespace) -> int:
    from arx.modules import witness
    witness.set_source("cli")   # los latidos de la CLI llevan su cuenta y el testigo no los toma por el servicio
    cmd = getattr(args, "witness_cmd", None) or "status"
    if cmd in ("install", "serve", "pair", "agents", "verify", "port-ok"):
        from arx.modules import witness_server as ws
        if cmd in ("pair", "agents", "verify", "port-ok"):
            ws.drop_privileges()   # root nunca toca el directorio de otro usuario (revisión de seguridad, fase 3)
        if cmd == "port-ok":
            host = ws.set_port_ok(args.server, args.port, args.remove)
            if host is None:
                print(tr("No single server with that name or id (arx witness agents), or the port is not valid."))
                return 1
            print(tr("✓ {host}: port {p} no longer alerts from outside", host=printable(host)[:40], p=args.port)
                  if not args.remove else tr("✓ {host}: port {p} alerts again", host=printable(host)[:40],
                                             p=args.port))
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
        r = witness.pair(args.url, args.pin, args.code, args.name)
        if r.get("ok"):
            print(tr("✓ Paired. The witness now receives this server's beat every minute and its incident log as "
                     "it is written."))
            print(tr("  agent id: {a}", a=r["agent"]))
            return 0
        print(tr("Could not pair: {e}", e=printable(r.get("error"))))
        return 1
    cfg = config.load_config() or {}
    if cmd == "remove":
        if not _word(cfg):
            return 1
        ok = witness.remove(args.which)
        print(tr("✓ Witness removed (it was told).") if ok else tr("No witness with that URL or name."))
        return 0 if ok else 1
    if cmd == "deadman":
        with config.locked():
            c = config.load_config() or {}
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
            config.save_config(c)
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
        if not _word(cfg):
            return 1
        p = witness.set_pause(secs, args.reason)
        witness.beat_once(cfg)  # que el testigo lo sepa ya, no al minuto
        from datetime import datetime, timezone
        until = datetime.fromtimestamp(p["until"], timezone.utc).isoformat(timespec="minutes")
        print(tr("✓ Paused until {until} UTC. Every witness has been told (and tells you, in case it wasn't you).",
                 until=until))
        return 0
    if cmd == "test":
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
    st = witness.status()
    print(tr("\n▸ Arx: external witness"))
    if not st["targets"]:
        print(tr("  witnesses      none: if someone stops Arx, only its own alert reports it (arx witness add)"))
    for t in st["targets"]:
        state = tr("✓ ok") if not t.get("last_error") else "✗ " + printable(t.get("last_error"))[:120]
        print(f"  {printable(t.get('name') or t['url'])[:40]:40} {state}")
        print(tr("      last beat accepted {ago} · log sent up to seq {seq} · {n} lines in total",
                 ago=_ago(t.get("last_ok")), seq=t.get("seq"), n=t.get("shipped", 0)))
        for note in t.get("notes") or []:
            print(f"      · {printable(note)[:160]}")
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
    for t in rep.get("tampers") or []:
        print(tr("  ⚠ line {line}: Arx noted: {d}", line=t.get("line"), d=printable(t.get("detail"))[:200]))
    for p in (rep.get("problems") or [])[:30]:
        print(tr("  ✗ line {line}: {what}", line=p.get("line"), what=printable(p.get("what"))))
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
    if cmd == "anchor":
        a = logchain.anchor()
        if not a:
            print(tr("The incident log is not sealed yet (it starts with the next incident)."))
            return 1
        print(tr("Anchor of the incident log (epoch {ep}, line {seq}):", ep=a["ep"], seq=a["seq"]))
        print(f"  {logchain.format_anchor(a)}")
        print(tr("Keep it OFF this server (a password manager, paper). With it, arx log verify --anchor checks every "
                 "seal written from now on; whoever takes this server later cannot forge them. Anyone who reads it "
                 "can forge the current hour's lines: do not paste it in a chat."))
        return 0
    anchor = None
    if args.anchor:
        anchor = logchain.parse_anchor(args.anchor)
        if anchor is None:
            print(tr("The anchor is ID:EPOCH:KEY (as printed by arx log anchor)."))
            return 1
    path = Path(args.file) if args.file else response._incidents_path()
    rep = logchain.verify(path, anchor_key=anchor, local=not args.file)
    return _print_verify(rep)
