"""Arx · export.cli — `arx export …`.

  arx export list                                   destinos, estado, retraso y último error
  arx export add syslog siem --host 10.0.0.5 --transport tls --format cef
  arx export add json file [--path /var/log/arx/events.json]
  arx export add slack team --min-sev high          (la URL del webhook por la entrada estándar o preguntada)
  arx export add webhook ops --hmac                 (genera la clave de firma y la enseña UNA vez)
  arx export add webhook ops --proxy-stdin          (un proxy con usuario y clave: por la entrada estándar)
  arx export add smtp mail --host smtp.example.com --from arx@example.com --to ops@example.com --user arx@…
  arx export add prometheus prom [--path …/arx.prom]
  arx export test NOMBRE                            un evento de prueba ahora, con el resultado
  arx export rm NOMBRE                              quitarlo (pide tu palabra: es dejar de vigilar fuera)
"""
from __future__ import annotations

import argparse
import secrets
import sys
import time
import urllib.parse

from arx import config
from arx.i18n import tr
from arx.redact import printable


def register(sub) -> None:
    from arx.export import sinks
    p = sub.add_parser("export", help=tr("send Arx events out: SIEM (syslog/CEF/JSON), Slack/Discord/Teams, "
                                         "webhooks, email, Prometheus"))
    s = p.add_subparsers(dest="export_cmd")
    s.add_parser("list", help=tr("destinations, state, lag and last error"))
    pa = s.add_parser("add", help=tr("a new destination (sends a test event)"))
    pa.add_argument("type", choices=sinks.TYPES)
    pa.add_argument("name")
    pa.add_argument("--min-sev", choices=("info", "low", "med", "high", "crit"), default=None)
    pa.add_argument("--kinds", default=None, help=tr("only these kinds (comma separated)"))
    pa.add_argument("--exclude-kinds", default=None, help=tr("never these kinds (comma separated)"))
    pa.add_argument("--host", default=None)
    pa.add_argument("--port", type=int, default=None)
    pa.add_argument("--transport", choices=("udp", "tcp", "tls"), default=None)
    pa.add_argument("--format", choices=("json", "cef"), default=None)
    pa.add_argument("--rfc", choices=("5424", "3164"), default=None)
    pa.add_argument("--facility", default=None)
    pa.add_argument("--pen", type=int, default=None, help=tr("your IANA Private Enterprise Number (syslog SD-ID)"))
    pa.add_argument("--framing", choices=("octet", "lf"), default=None)
    pa.add_argument("--ca", default=None, help=tr("CA file to verify the server (default: the system's)"))
    pa.add_argument("--cert", default=None, help=tr("client certificate (mutual TLS)"))
    pa.add_argument("--key", default=None, help=tr("client key (mutual TLS)"))
    pa.add_argument("--pin", default=None, help=tr("sha256 of the server certificate, checked as well"))
    pa.add_argument("--server-name", default=None)
    pa.add_argument("--path", default=None)
    pa.add_argument("--url-stdin", action="store_true", help=tr("read the URL from standard input"))
    pa.add_argument("--hmac", action="store_true", help=tr("sign webhooks (X-Arx-Signature); shows the key once"))
    pa.add_argument("--proxy", default=None,
                    help=tr("http://host:port, without user and password (a proxy with them: --proxy-stdin)"))
    pa.add_argument("--proxy-stdin", action="store_true",
                    help=tr("read the proxy URL from standard input, kept with the secrets (one with a user and a "
                            "password goes this way)"))
    pa.add_argument("--from", dest="sender", default=None)
    pa.add_argument("--to", default=None, help=tr("addresses, comma separated"))
    pa.add_argument("--user", default=None)
    pa.add_argument("--security", choices=("starttls", "tls", "none"), default=None)
    pa.add_argument("--password-stdin", action="store_true")
    pa.add_argument("--digest", type=int, default=None, help=tr("email: seconds to gather events (crit: never waits)"))
    pa.add_argument("--evidence", action="store_true", help=tr("include the evidence summary (never file contents)"))
    pa.add_argument("--backfill", action="store_true", help=tr("also send what is already in the log"))
    pa.add_argument("--lapi", default=None, help=tr("CrowdSec LAPI URL (default http://127.0.0.1:8080)"))
    pa.add_argument("--machine-id", default=None, help=tr("CrowdSec machine id (cscli machines add)"))
    pa.add_argument("--ban-duration", default=None,
                    help=tr("CrowdSec: how long the other bouncers ban an IP Arx blocked (default 4h)"))
    pa.add_argument("--signals-only", action="store_true",
                    help=tr("CrowdSec: send alerts without ban decisions (nothing is blocked elsewhere)"))
    pa.add_argument("--no-test", action="store_true")
    pt = s.add_parser("test", help=tr("send a test event now"))
    pt.add_argument("name")
    pr = s.add_parser("rm", help=tr("remove a destination (asks for your word)"))
    pr.add_argument("name")
    pw = s.add_parser("wazuh-rules", help=tr("print the Wazuh rules for Arx events (for the Wazuh manager)"))
    pw.add_argument("--agent", action="store_true", help=tr("print the agent's localfile block instead"))


def run(args: argparse.Namespace) -> int:
    cmd = getattr(args, "export_cmd", None) or "list"
    return {"list": _list, "add": _add, "test": _test, "rm": _rm, "wazuh-rules": _wazuh}[cmd](args)


def _wazuh(args) -> int:
    from arx.export import wazuh
    sys.stdout.write(wazuh.OSSEC_LOCALFILE if args.agent else wazuh.rules_xml())
    return 0


def _ago(ts) -> str:
    if not ts:
        return tr("never")
    s = max(0, int(time.time() - float(ts)))
    return f"{s} s" if s < 120 else f"{s // 60} min" if s < 7200 else f"{s // 3600} h"


def _list(_args) -> int:
    from arx.export import status
    rows = status()
    if not rows:
        print(tr("No export destinations. Add one with:  arx export add TYPE NAME  (arx export add -h)"))
        return 0
    for r in rows:
        st = r["state"]
        if r["errors"]:
            state = tr("INVALID: {e}", e="; ".join(r["errors"]))
        elif r["disabled"]:
            state = tr("disabled")
        elif st.get("broken") or (st.get("last_error") and not st.get("last_ok")):
            state = tr("FAILING: {e}", e=printable(st.get("last_error")))
        elif st.get("last_error"):
            state = tr("retrying: {e}", e=printable(st.get("last_error")))
        else:
            state = tr("ok")
        lag = r["lag"]
        print(f"  {printable(r['name']):<14} {printable(r['type']):<10} ≥{r['spec'].get('min_sev') or '-':<5} "
              + tr("{state} · sent {n} · last ok {ago} · behind {lag}", state=state, n=int(st.get("sent") or 0),
                   ago=_ago(st.get("last_ok")), lag=tr("nothing") if not lag else f"{lag} B"))
    return 0


def _read_secret(prompt: str, from_stdin: bool) -> str:
    if from_stdin or not sys.stdin.isatty():
        return sys.stdin.readline().strip()
    return config.read_masked(prompt).strip()


def _proxy_errors(args) -> list[str]:
    """Lo que está mal en el proxy pedido; el de --proxy, sin usuario ni clave (la línea de órdenes la lee cualquiera
    en este equipo: esos van por --proxy-stdin, con los secretos)."""
    from arx.export import sinks
    from arx.export.transports import proxy_problem
    if args.type not in sinks.PROXY_TYPES:
        return ["proxy: " + tr("only for {t}", t=", ".join(sinks.PROXY_TYPES))]
    if args.proxy is not None and args.proxy_stdin:
        return ["proxy: " + tr("--proxy or --proxy-stdin, not both")]
    why = proxy_problem(args.proxy) if args.proxy is not None else None
    return ["proxy: " + why] if why else []


def _split(v):
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def _add(args) -> int:
    from arx.export import sinks
    cfg = config.load_config_disk()
    exp = cfg.setdefault("export", {})
    lst = exp.setdefault("sinks", [])
    if any(isinstance(s, dict) and s.get("name") == args.name for s in lst):
        print(tr("There is already a destination called {n} (arx export rm {n} first).", n=printable(args.name)))
        return 1
    spec = {"name": args.name, "type": args.type}
    opt = {"min_sev": args.min_sev, "kinds": _split(args.kinds), "exclude_kinds": _split(args.exclude_kinds),
           "host": args.host, "port": args.port, "transport": args.transport, "format": args.format,
           "rfc": args.rfc, "facility": args.facility, "pen": args.pen, "framing": args.framing, "ca": args.ca,
           "cert": args.cert, "key": args.key, "pin": args.pin, "server_name": args.server_name, "path": args.path,
           "proxy": args.proxy, "from": args.sender, "to": _split(args.to), "user": args.user,
           "security": args.security, "digest_s": args.digest, "evidence": args.evidence or None,
           "backfill": args.backfill or None, "lapi": args.lapi, "machine_id": args.machine_id,
           "ban_duration": args.ban_duration, "decisions": False if args.signals_only else None}
    spec.update({k: v for k, v in opt.items() if v is not None})
    if args.type == "prometheus" and not spec.get("path"):
        from arx.export import prom
        spec["path"] = prom.default_path()
        if not spec["path"]:
            print(tr("No node_exporter textfile directory here; give one with --path DIR/arx.prom"))
            return 1
    errs = sinks.validate(spec)
    if args.proxy is not None or args.proxy_stdin:
        errs += _proxy_errors(args)
    if errs:
        print(tr("Not valid: {e}", e="; ".join(errs)))
        return 1
    new_secrets = {}
    if args.type in ("webhook", *sinks.CHAT_TYPES):
        url = _read_secret(tr("Webhook URL (not shown): "), args.url_stdin)
        try:
            from arx.export.transports import check_url
            check_url(url)
        except Exception as e:
            print(tr("Not valid: {e}", e=str(e)))
            return 1
        new_secrets["url"] = url
        # el servidor (no la ruta, que es el secreto), en la configuración que avala el gate: lo que Arx nunca corta
        spec["url_host"] = urllib.parse.urlsplit(url).hostname
    if args.type == "webhook" and args.hmac:
        new_secrets["hmac"] = secrets.token_urlsafe(32)
    if args.type == "smtp" and spec.get("user"):
        new_secrets["password"] = _read_secret(tr("SMTP password (not shown): "), args.password_stdin)
    if args.type == "crowdsec":
        new_secrets["password"] = _read_secret(tr("CrowdSec machine password (not shown): "), args.password_stdin)
    if args.proxy_stdin:
        from arx.export.transports import proxy_problem
        proxy = _read_secret(tr("Proxy URL (not shown): "), False)
        why = proxy_problem(proxy, with_user=True)
        if why:
            print(tr("Not valid: {e}", e="proxy: " + why))
            return 1
        new_secrets["proxy"] = proxy
        spec["proxy_host"] = urllib.parse.urlsplit(proxy).hostname   # sin usuario ni clave, como url_host
    asked = False
    if new_secrets:
        # el pase antes de escribir sus secretos: el gate renueva sus huellas con él (selfprotect.DEST_OPS)
        from arx import accounts
        if accounts.exist():
            if accounts.authorize("configure", f"export add {args.name}") is None:
                return 1
            asked = True
        sec = config.load_secrets()
        for k, v in new_secrets.items():
            sec[sinks.secret_key(args.name, k)] = v
        config.save_secrets(sec)
    lst.append(spec)
    from arx.export import runner
    runner.forget(args.name)                      # un destino viejo con ese nombre no deja su cursor
    runner.init_cursor(args.name, bool(args.backfill))
    from arx.modules import config_cli
    ok, why = config_cli.official_save(cfg, f"export add {args.name}", asked=asked)
    if not ok:
        if new_secrets:                           # sin el destino, tampoco quedan sus secretos
            from arx.modules import destkeys
            sec = config.load_secrets()
            for k in new_secrets:
                destkeys.drop(sec, sinks.secret_key(args.name, k))
            destkeys.save(sec)
        print("⛔ " + why)
        return 1
    from arx.modules import response
    response.record({"kind": "export_added", "sev": "info",
                     "detail": tr("export destination {n} added ({t})", n=args.name, t=args.type)})
    print(tr("✓ destination {n} added ({t}). The guard starts sending within a minute.", n=printable(args.name),
             t=args.type))
    if "hmac" in new_secrets:
        print(tr("  signing key (give it to the receiver; it is not shown again):"))
        print(f"    {new_secrets['hmac']}")
    if not args.no_test:
        return _test(args)
    return 0


def send_test(name: str) -> str | None:
    """Manda el evento de prueba por ese destino, aquí y ahora. None si llegó; si no, el error."""
    from arx.export import schema, sinks
    from arx.export.transports import Permanent, Transient
    spec = next((s for s in ((config.load_config().get("export") or {}).get("sinks") or [])
                 if isinstance(s, dict) and s.get("name") == name), None)
    if spec is None:
        return tr("no destination called {n}", n=name)
    if (errs := sinks.validate(spec)):
        return "; ".join(errs)
    try:
        sink = sinks.build(spec)
        try:
            sink.deliver([schema.test_event()])
        finally:
            sink.close()
    except (Transient, Permanent) as e:
        return str(e)
    return None


def _test(args) -> int:
    from arx.export import sinks
    from arx.modules import destkeys
    fields = sorted({f for fs in sinks.SECRET_FIELDS.values() for f in fs})
    if not destkeys.account_for("operate", f"export test {args.name}", [f"export.{args.name}.{f}" for f in fields]):
        return 1
    err = send_test(args.name)
    if err is None:
        print(tr("✓ test event delivered to {n}", n=printable(args.name)))
        return 0
    print(tr("✗ {n}: {e}", n=printable(args.name), e=printable(err)))
    return 1


def _rm(args) -> int:
    from arx.export import runner, sinks
    from arx.modules.witness_cli import _word
    cfg = config.load_config_disk()
    lst = (cfg.get("export") or {}).get("sinks") or []
    keep = [s for s in lst if not (isinstance(s, dict) and s.get("name") == args.name)]
    if len(keep) == len(lst):
        print(tr("No destination called {n}.", n=printable(args.name)))
        return 1
    print(tr("Removing {n}: Arx stops sending its events there (it is loosening: your word).", n=printable(args.name)))
    if not _word(cfg, action=f"export rm {args.name}"):
        return 1
    cfg["export"]["sinks"] = keep
    from arx.modules import config_cli
    ok, why = config_cli.official_save(cfg, f"export rm {args.name}", asked=True)
    if not ok:
        print("⛔ " + why)
        return 1
    sec = config.load_secrets()
    fields = sorted({f for fs in sinks.SECRET_FIELDS.values() for f in fs})
    from arx.modules import destkeys
    if any([destkeys.drop(sec, sinks.secret_key(args.name, f)) for f in fields]):
        destkeys.save(sec)
    runner.forget(args.name)
    from arx.modules import response
    response.record({"kind": "export_removed", "sev": "med", "detail": tr("export destination {n} removed",
                                                                         n=args.name)})
    print(tr("✓ removed."))
    return 0
