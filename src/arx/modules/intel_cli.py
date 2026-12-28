"""Arx · intel_cli — `arx intel …`: la reputación de las IP (AbuseIPDB) y, si lo decides, reportar.

  arx intel                                   estado: clave, consultas de hoy, reportar sí/no
  arx intel abuseipdb --key-stdin             tu clave de AbuseIPDB (por la entrada estándar o preguntada)
  arx intel abuseipdb --report on|off         reportar lo que Arx bloqueó (APAGADO por defecto; encenderlo avisa y
                                              pide tu palabra)
  arx intel abuseipdb --off                   dejar de consultar (y borrar la clave)
  arx intel check <ip>                        consultar una IP ahora
"""
from __future__ import annotations

import argparse
import sys
import time

from arx import config
from arx.i18n import tr
from arx.modules import destkeys
from arx.redact import printable

WARNING = (
    "Reporting sends to AbuseIPDB, for every IP that Arx blocks for brute force, a port scan or a guessed password:\n"
    "  · the IP, the attack category and the time;\n"
    "  · a fixed comment: «Blocked by Arx (arx security agent): brute force against SSH» (or the service).\n"
    "Never your server's name or address, account names, paths or anything else of yours.\n"
    "What you report becomes public in AbuseIPDB's database and is used by others to block that IP: a customer of\n"
    "yours who mistyped a password many times could end up listed. Each IP is reported at most once a day, and only\n"
    "public addresses. AbuseIPDB's terms apply to your key (abuseipdb.com/legal). You can turn it off at any time:\n"
    "  arx intel abuseipdb --report off")


def register(sub) -> None:
    p = sub.add_parser("intel", help=tr("IP reputation with AbuseIPDB (your key); reporting what Arx blocked, only if "
                                        "you turn it on"))
    s = p.add_subparsers(dest="intel_cmd")
    s.add_parser("status", help=tr("key, checks today, reporting on or off"))
    a = s.add_parser("abuseipdb", help=tr("set up AbuseIPDB"))
    a.add_argument("--key-stdin", action="store_true", help=tr("read the API key from standard input"))
    a.add_argument("--key", action="store_true", help=tr("ask for the API key (not shown)"))
    a.add_argument("--report", choices=("on", "off"), default=None,
                   help=tr("report what Arx blocked (off by default; turning it on warns and asks for your word)"))
    a.add_argument("--off", action="store_true", help=tr("stop checking and forget the key"))
    c = s.add_parser("check", help=tr("check an IP now"))
    c.add_argument("ip")
    cs = s.add_parser("crowdsec", help=tr("apply your CrowdSec decisions (bouncer)"))
    cs.add_argument("--lapi", default=None, help="http://127.0.0.1:8080")
    cs.add_argument("--key-stdin", action="store_true", help=tr("read the bouncer key from standard input"))
    cs.add_argument("--key", action="store_true", help=tr("ask for the bouncer key (not shown)"))
    cs.add_argument("--ca", default=None, help=tr("CA file to verify an https LAPI"))
    cs.add_argument("--off", action="store_true", help=tr("stop applying CrowdSec decisions and remove them"))


def run(args: argparse.Namespace) -> int:
    cmd = getattr(args, "intel_cmd", None) or "status"
    return {"status": _status, "abuseipdb": _abuseipdb, "check": _check, "crowdsec": _crowdsec}[cmd](args)


def _status(_args=None) -> int:
    from arx.modules import crowdsec, intel
    if crowdsec.key():
        st = crowdsec.saved_status()
        print(tr("CrowdSec: {mode} · {lapi} · {n} decisions in force · {r} refused{err}",
                 mode=st.get("mode", tr("not started yet")), lapi=crowdsec.settings()["lapi"],
                 n=st.get("active", 0), r=st.get("refused", 0),
                 err=f" · {printable(st['error'])}" if st.get("error") else ""))
    else:
        print(tr("CrowdSec: off (arx intel crowdsec --key)"))
    s = intel.settings()
    st = intel._load()
    today = time.strftime("%Y-%m-%d", time.gmtime())
    if not destkeys.known("intel.abuseipdb"):
        print(tr("AbuseIPDB: off (no key). To check the reputation of the IPs in your alerts:  "
                 "arx intel abuseipdb --key"))
        return 0
    print(tr("AbuseIPDB: {state} · {n} of {max} checks today · {c} IPs in cache", state=tr("on") if s["enabled"]
             else tr("off"), n=int(st["day"].get(today, 0)), max=s["daily_checks"], c=len(st["cache"])))
    p = intel.pause()
    if p:
        why = {"key": tr("AbuseIPDB rejected the key"), "rate": tr("AbuseIPDB rate limit"),
               "net": tr("AbuseIPDB unreachable")}.get(p["why"], p["why"])
        print(tr("  paused until {t} UTC: {why}", t=time.strftime("%Y-%m-%d %H:%M", time.gmtime(p["until"])),
                 why=why))
    print(tr("  reporting: {v}", v=tr("ON ({n} IPs reported)", n=len(st["reported"])) if s["report"]
             else tr("off (arx intel abuseipdb --report on)")))
    return 0


def _set(asked: bool = False, **values) -> bool:
    """intel.abuseipdb, por el camino oficial (config_cli.official_save). False: no se cambió y ya se dijo por qué."""
    from arx.modules import config_cli
    cfg = config.load_config_disk()
    intel = cfg.setdefault("intel", {})
    a = intel.setdefault("abuseipdb", {})
    for k, v in values.items():
        if v is None:
            a.pop(k, None)
        else:
            a[k] = v
    ok, why = config_cli.official_save(cfg, "intel abuseipdb", asked=asked)
    if not ok:
        print("⛔ " + why)
    return ok


def _abuseipdb(args) -> int:
    from arx import accounts
    from arx.modules import intel, response
    # la clave dice a qué servicio se pregunta y con qué cuenta se informa: ponerla, cambiarla u olvidarla lo autoriza una
    # cuenta siempre, cambie o no la configuración
    if args.off:
        if accounts.authorize("configure", "intel abuseipdb off") is None or not _set(asked=True, report=None, off=None):
            return 1
        sec = config.load_secrets()
        if destkeys.drop(sec, intel.SECRET):
            destkeys.save(sec)
        response.record({"kind": "intel_off", "sev": "info", "detail": tr("AbuseIPDB turned off")})
        print(tr("✓ AbuseIPDB off: no checks, no reports, key forgotten."))
        return 0
    if args.key or args.key_stdin:
        key = sys.stdin.readline().strip() if args.key_stdin or not sys.stdin.isatty() \
            else config.read_masked(tr("AbuseIPDB API key (shown as ***): ")).strip()
        if not key or len(key) < 32 or not key.isalnum():
            print(tr("That does not look like an AbuseIPDB key (letters and digits, about 80 characters)."))
            return 1
        # la llave decide a qué cuenta van los informes: con una cuenta, y el gate guarda su huella con ese pase
        if accounts.authorize("configure", "intel abuseipdb key") is None or not _set(asked=True, off=None):
            return 1
        sec = config.load_secrets()
        sec[intel.SECRET] = key
        config.save_secrets(sec)
        intel.clear_pause()           # una clave nueva: se vuelve a intentar ya
        print(tr("✓ key saved. The IPs in your alerts now carry their AbuseIPDB reputation. Reporting stays off."))
    if args.report == "on":
        if not destkeys.known("intel.abuseipdb"):
            print(tr("First the key:  arx intel abuseipdb --key"))
            return 1
        print(tr(WARNING))
        if accounts.authorize("configure", "abuseipdb report on") is None:
            return 1
        if not _set(asked=True, report=True):
            return 1
        response.record({"kind": "intel_report_on", "sev": "info",
                         "detail": tr("reporting to AbuseIPDB turned on")})
        print(tr("✓ reporting on. Arx reports what it blocks (brute force, scans, guessed passwords)."))
    elif args.report == "off":
        if not _set(report=None):
            return 1
        response.record({"kind": "intel_report_off", "sev": "info",
                         "detail": tr("reporting to AbuseIPDB turned off")})
        print(tr("✓ reporting off. Checking the reputation continues."))
    if not (args.key or args.key_stdin or args.report or args.off):
        return _status()
    return 0


def _saved(cfg: dict, action: str) -> bool:
    from arx.modules import config_cli
    ok, why = config_cli.official_save(cfg, action, asked=True)
    if not ok:
        print("⛔ " + why)
    return ok


def _crowdsec(args) -> int:
    from arx import accounts
    from arx.modules import crowdsec, response
    cfg = config.load_config_disk()
    c = cfg.setdefault("crowdsec", {})
    if args.off:
        cfg.pop("crowdsec", None)
        if accounts.authorize("configure", "intel crowdsec off") is None or not _saved(cfg, "crowdsec off"):
            return 1
        sec = config.load_secrets()
        if sec.pop(crowdsec.SECRET, None) is not None:
            config.save_secrets(sec)
        crowdsec.flush()
        response.record({"kind": "crowdsec_off", "sev": "info", "detail": tr("CrowdSec decisions no longer applied")})
        print(tr("✓ CrowdSec off: its decisions were removed from Arx's firewall (Arx's own blocks stay)."))
        return 0
    if args.lapi:
        from arx.export.transports import Permanent, check_url
        try:
            check_url(args.lapi)
        except Permanent as e:
            print(tr("Not valid: {e}", e=str(e)))
            return 1
        c["lapi"] = args.lapi.rstrip("/")
    if args.ca:
        c["ca"] = args.ca
    key = None
    if args.key or args.key_stdin:      # antes que la cuenta: por la entrada estándar, la clave es la primera línea
        key = sys.stdin.readline().strip() if args.key_stdin or not sys.stdin.isatty() \
            else config.read_masked(tr("CrowdSec bouncer key (shown as ***): ")).strip()
        if not key or len(key) < 16:
            print(tr("That does not look like a bouncer key (cscli bouncers add arx)."))
            return 1
    if (args.lapi or args.ca or key) and \
            (accounts.authorize("configure", "intel crowdsec") is None or not _saved(cfg, "crowdsec")):
        return 1
    if key:
        sec = config.load_secrets()
        sec[crowdsec.SECRET] = key
        config.save_secrets(sec)
        try:
            got = crowdsec.fetch(False)
        except Exception as e:  # noqa: BLE001
            print(tr("✗ the LAPI did not answer ({e}). Saved anyway: the guard keeps trying.", e=printable(str(e))))
            return 1
        print(tr("✓ CrowdSec connected ({lapi}). The guard applies its decisions within seconds; already {n} new.",
                 lapi=crowdsec.settings()["lapi"], n=len(got.get("new") or [])))
        response.record({"kind": "crowdsec_on", "sev": "info",
                         "detail": tr("CrowdSec decisions applied from {lapi}", lapi=crowdsec.settings()["lapi"])})
    return _status() if not (args.key or args.key_stdin) else 0


def _check(args) -> int:
    from arx.modules import intel
    if not intel.public_ip(args.ip):
        print(tr("{ip} is not a public IP: nothing to check.", ip=printable(args.ip)))
        return 1
    if not destkeys.known("intel.abuseipdb"):
        print(tr("First the key:  arx intel abuseipdb --key"))
        return 1
    if not destkeys.account_for("operate", "intel check", ["intel.abuseipdb"]):
        return 1
    rep = intel.check(args.ip)
    if not rep:
        p = intel.pause()
        if p and p["why"] == "key":
            print(tr("AbuseIPDB rejected the key. Save a valid one:  arx intel abuseipdb --key"))
            return 1
        print(tr("No answer from AbuseIPDB (network, key or today's budget)."))
        return 1
    print(f"{args.ip}: {intel.line(rep)}")
    return 0
