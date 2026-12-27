"""Arx · workwin: the work window of a system operator (0.1.3, decision 7).

Whoever does the daily work of a server (users, printers, scanners, management programs, installers that are not
packages) opens a window with their own Arx account and second factor, a reason and a time limit, and optionally a
scope (units, paths, packages). The window belongs to the session that opened it: its loginuid and its audit session,
from the kernel. Nothing done in it is accepted by itself:

  · what Arx would call an attack is handled as always, at once (A);
  · what is dangerous (a service listening outside, new persistence, a program with no package running as root,
    set-uid or capabilities, sudoers, PAM, sshd, keys, an account of level High or Critical, the firewall) is said at
    once to the security officer, and the work goes on (B);
  · the rest of the work of that session is put together as a proposal, said once when the window closes (C);
  · what another session does, or what cannot be placed, is as always (D).

The gate keeps the windows (`Keeper.windows`, kind «work»); this module checks a request, opens and closes them from
the terminal, and sorts what a window's session did.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time

from arx.i18n import N_, tr
from arx.redact import printable
from arx.textio import textlines

WORK_MIN_S = 5 * 60
WORK_DEFAULT_S = 4 * 3600
WORK_MAX_S = 8 * 3600
REASON_MIN, REASON_MAX = 8, 200
SCOPE_MAX = 32
_UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:-]{1,120}(\*)?$")
_PKG_RE = re.compile(r"^(?:@upgrades|[a-z0-9][a-z0-9+._-]{1,100}\*?)$")
_DUR = re.compile(r"^(\d{1,4})\s*([mh]?)$")
# never in a scope: Arx itself, the doors into the server, the kernel and the root of everything
NEVER_PATHS = ("/etc/arx", "/var/lib/arx", "/usr/lib/arx", "/run/arx", "/etc/sudoers", "/etc/sudoers.d", "/etc/pam.d",
               "/etc/pam.conf", "/etc/ssh", "/etc/security", "/etc/passwd", "/etc/shadow", "/etc/group",
               "/etc/gshadow", "/etc/polkit-1", "/usr/share/polkit-1", "/etc/nsswitch.conf", "/etc/doas.conf",
               "/boot", "/lib/modules", "/usr/lib/modules")


def parse_duration(text) -> int | None:
    """«90», «90m», «2h» → seconds, between WORK_MIN_S and WORK_MAX_S; None if not."""
    m = _DUR.match(str(text or "").strip().lower())
    if not m:
        return None
    s = int(m.group(1)) * (3600 if m.group(2) == "h" else 60)
    return s if WORK_MIN_S <= s <= WORK_MAX_S else None


def _path_ok(p: str) -> str | None:
    if not isinstance(p, str) or not p.startswith("/") or "\0" in p:
        return "path"
    n = os.path.normpath(p)
    if n.count("/") < 2:
        return "path_broad"          # /etc, /usr, / : too broad
    for bad in NEVER_PATHS:
        if n == bad or n.startswith(bad.rstrip("/") + "/") or bad.startswith(n + "/"):
            return "path_never"
    parts = n.split("/")
    if ".ssh" in parts or any(x.startswith("authorized_keys") for x in parts):
        return "path_never"
    return None


def _names_arx(it: str) -> bool:
    """Is it Arx's own name, or a prefix (ending in *) that takes Arx's in too (a*, ar*, arx-*)?"""
    low = it.lower()
    base = low[:-1] if low.endswith("*") else low
    return base.startswith("arx") or (low.endswith("*") and "arx".startswith(base))


def check_request(req: dict) -> dict:
    """The window asked for, checked: {"reason", "seconds", "scope", "origin"} or {"error": code}. The same check
    runs in the command and in the gate."""
    reason = printable(str(req.get("reason") or "")).strip()
    if not REASON_MIN <= len(reason) <= REASON_MAX:
        return {"error": "reason"}
    try:
        seconds = int(req.get("seconds") or WORK_DEFAULT_S)
    except (TypeError, ValueError):
        return {"error": "duration"}
    if not WORK_MIN_S <= seconds <= WORK_MAX_S:
        return {"error": "duration"}
    scope = req.get("scope") or {}
    if not isinstance(scope, dict):
        return {"error": "scope"}
    out = {"units": [], "paths": [], "packages": []}
    for key in out:
        items = scope.get(key) or []
        if not isinstance(items, list) or len(items) > SCOPE_MAX:
            return {"error": "scope"}
        for it in items:
            it = str(it).strip()
            if key == "units":
                if not _UNIT_RE.fullmatch(it):
                    return {"error": "unit"}
                if _names_arx(it):
                    return {"error": "unit_never"}
            elif key == "paths":
                bad = _path_ok(it)
                if bad:
                    return {"error": bad}
                it = os.path.normpath(it)
            elif not _PKG_RE.fullmatch(it):
                return {"error": "package"}
            elif _names_arx(it):
                return {"error": "package_never"}
            if it not in out[key]:
                out[key].append(it)
    origin = req.get("origin")
    return {"reason": reason, "seconds": seconds, "scope": out,
            "origin": str(origin)[:45] if isinstance(origin, str) and origin else None}


def grant_action(spec: dict) -> str:
    """The action the account's second factor is given for: this window and no other (its reason, time and scope)."""
    body = json.dumps({k: spec.get(k) for k in ("reason", "seconds", "scope")}, sort_keys=True, ensure_ascii=False)
    return f"window open {hashlib.sha256(body.encode()).hexdigest()[:12]}"


def confirm_action(wid) -> str:
    """The action of confirming that window and no other."""
    return f"window confirm {printable(str(wid or ''))[:16]}"


ERRORS = {
    "reason": N_("say why, in 8 to 200 characters:  --reason \"…\""),
    "duration": N_("the time is from 5 minutes to 8 hours (for example  --for 2h)"),
    "scope": N_("a scope has up to 32 units, paths and packages"),
    "unit": N_("that is not the name of a unit"),
    "unit_never": N_("Arx's own units are never in a window"),
    "path": N_("a path is absolute"),
    "path_broad": N_("that path is too broad: give the folder of the work (for example /etc/nginx, not /etc)"),
    "path_never": N_("Arx, its accounts and the doors into the server (sudoers, PAM, sshd, keys, passwd) are never in a "
                     "window: a change there is said at once, as always"),
    "package": N_("that is not the name of a package (a name, a prefix ending in *, or @upgrades)"),
    "package_never": N_("Arx's own package is never in a window"),
    "grant": N_("the account was not authorized for this window"),
    "session": N_("this terminal is not a login session the kernel can name: a window belongs to a session"),
    "none": N_("there is no open work window of yours here"),
}


def error_text(code: str) -> str:
    return tr(ERRORS.get(code, code))


# ── the command ──────────────────────────────────────────────────────────────
def register(sub) -> None:
    p = sub.add_parser("window", help=tr("a work window for the daily work of this server (with your Arx account)"))
    s = p.add_subparsers(dest="window_cmd")
    o = s.add_parser("open", help=tr("open a work window for this session"))
    o.add_argument("--reason", required=True)
    o.add_argument("--for", dest="duration", default="4h", help=tr("from 5m to 8h (4h by default)"))
    o.add_argument("--units", default="", help=tr("units, comma-separated (a name, or a prefix ending in *)"))
    o.add_argument("--paths", default="", help=tr("folders or files, comma-separated"))
    o.add_argument("--packages", default="", help=tr("packages, comma-separated (or @upgrades)"))
    c = s.add_parser("close", help=tr("close your work window now (it only hardens)"))
    c.add_argument("id", nargs="?")
    s.add_parser("list", help=tr("the work windows open now"))
    r = s.add_parser("review", help=tr("what a window proposes and what was said at once, numbered"))
    r.add_argument("id")
    a = s.add_parser("accept", help=tr("accept some of what a window proposes (decide): by number, or all of the list "
                                       "you saw with its witness"))
    a.add_argument("id")
    a.add_argument("numbers", nargs="?", default="")
    a.add_argument("--all", dest="witness", default=None)
    f = s.add_parser("confirm", help=tr("it is that person (decide): the signals of a stolen account were a false "
                                        "alarm"))
    f.add_argument("id")


def _ask(req: dict):
    from arx.modules import selfprotect
    return selfprotect.ask_gate(req, limit=1 << 18)


def windows() -> list[dict] | None:
    """The work windows the gate knows (open and closed), as the guardian gets them; None if it does not answer."""
    r = _ask({"op": "windows"}) or {}
    if not isinstance(r.get("windows"), list):
        return None
    return [w for w in r["windows"] if isinstance(w, dict) and w.get("kind") == "work"]


def _live(w: dict, now: float) -> bool:
    return not w.get("closed_by") and float(w.get("until") or 0) > now


def run(args) -> int:
    from arx import accounts
    if os.geteuid() != 0:
        print(tr("This needs root:  sudo arx window …"))
        return 1
    cmd = getattr(args, "window_cmd", None) or "list"
    if cmd == "close":
        r = _ask({"op": "work_close", "id": args.id or ""}) or {}
        if r.get("ok"):
            print(tr("✓ work window closed: {ids}. The summary goes to whoever looks after security.",
                     ids=", ".join(r.get("closed") or [])))
            return 0
        print("⚠ " + error_text(str(r.get("why") or "none")))
        return 1
    if cmd == "list":
        now = time.time()
        ws = [w for w in (_ask({"op": "work_list"}) or {}).get("windows") or [] if float(w.get("until") or 0) > now]
        if not ws:
            print(tr("No work window is open."))
            return 0
        for w in ws:
            scope = w.get("scope") or {}
            what = ", ".join(x for k in ("units", "paths", "packages") for x in scope.get(k) or []) or tr("any")
            print(tr("  {id}  {account}  until {until} UTC  · {reason} · scope: {scope}", id=w.get("id"),
                     account=w.get("account"), until=time.strftime("%H:%M", time.gmtime(float(w.get("until")))),
                     reason=printable(str(w.get("reason") or "")), scope=printable(what)))
        return 0
    if cmd == "review":
        return _review(args.id)
    if cmd in ("accept", "confirm") and not accounts.governed():
        print(tr("This needs an Arx account (create the first with:  arx account init <name>)."))
        return 1
    if cmd == "accept":
        return _accept(args.id, args.numbers, args.witness)
    if cmd == "confirm":
        creds = accounts.authorize_creds("decide", confirm_action(args.id))
        if creds is None:
            return 1
        r = _ask({"op": "work_confirm", "id": args.id, **(creds.gate or {})}) or {}
        if not r.get("ok"):
            print("⚠ " + error_text(str(r.get("why") or "none")))
            return 1
        print(tr("✓ Window {id}: it is that person. What it proposes goes into its summary again.", id=args.id))
        return 0
    if not accounts.governed():
        print(tr("A work window is opened with an Arx account and its second factor: create the accounts first "
                 "(sudo arx account init <name>)."))
        return 1
    seconds = parse_duration(args.duration)
    if seconds is None:
        print("⚠ " + error_text("duration"))
        return 1
    split = lambda v: [x.strip() for x in str(v or "").split(",") if x.strip()]   # noqa: E731
    req = {"reason": args.reason, "seconds": seconds,
           "scope": {"units": split(args.units), "paths": split(args.paths), "packages": split(args.packages)}}
    spec = check_request(req)
    if spec.get("error"):
        print("⚠ " + error_text(spec["error"]))
        return 1
    creds = accounts.authorize_creds("window", grant_action(spec))
    if creds is None:
        return 1
    r = _ask({"op": "work_open", **req, **(creds.gate or {})}) or {}
    if not r.get("ok"):
        print("⚠ " + error_text(str(r.get("error") or r.get("why") or "grant")))
        return 1
    print(tr("✓ work window {id} open until {until} UTC for this session. Whoever looks after security is told now; "
             "what is dangerous is said at once, the rest goes into one summary when it closes:  sudo arx window close",
             id=r["id"], until=time.strftime("%H:%M", time.gmtime(float(r["until"])))))
    return 0


# ── what whoever looks after security is told: the opening, and the summary when it closes ─────────────────────────
SUMMARY_KEEP_S = 86400   # a summary goes on in the sweeps this long after it was first said (it is alerted once)
SILENT_S = 600           # past its time by this much and with a gate that does not answer, a window is taken as closed
RESTARTED = "arx:restart"
KEEP_S = 30 * 86400      # how long the record of a window is kept (review and accept)
ITEMS_MAX = 500
_summaries: dict[str, dict] = {}   # the summaries that could not be written down (a full disk): not worked out again
_met: set[str] = set()             # the windows this process saw first: one of before belongs to another guardian
STATE = "work-windows.json"
LOCK = "work-windows"

# the classes (decision 7): A an attack, as always; B dangerous, said at once to security and kept open; C the work of
# the session, put together as a proposal for when it closes; D what is not that session's (or out of its scope), as
# always. Being done in a window never accepts anything by itself and never turns a detection off.
B_KINDS = frozenset({"suid_new", "sgid_new", "file_caps_new", "firewall_weakened", "firewall_reset", "mac_weakened",
                     "sysctl_weakened", "kernel_module_new", "bpf_hook_new", "account_new_powerful", "privileged_files",
                     "integrity",   # every integrity group is a door or a persistence
                     # a way out that the count of the traffic does not see: nobody's work asks for it without saying so
                     "net_tunnel", "raw_socket", "remote_access", "mute_listener", "nat_port", "box_address", "iface_promiscuous", "data_out"})


def _unix_user(loginuid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(loginuid)).pw_name
    except (KeyError, TypeError, ValueError, OverflowError):
        return None


def _clock(t: float) -> str:
    return time.strftime("%H:%M", time.gmtime(t))


def _scope_text(scope: dict) -> str:
    n = sum(len(scope.get(k) or []) for k in ("units", "paths", "packages"))
    return tr("any") if not n else tr("{units} unit(s), {paths} path(s), {packages} package(s)",
                                      units=len(scope.get("units") or []), paths=len(scope.get("paths") or []),
                                      packages=len(scope.get("packages") or []))


def _state_path():
    from arx import config
    return config.state_dir() / STATE


def load_state() -> dict:
    from arx import config
    d = config.read_json(_state_path(), {})
    return d if isinstance(d, dict) else {}


def _update(fn) -> None:
    """Read, change and write the record of the windows under its lock (the guardian writes it; review and accept too)."""
    from arx import config
    with config.locked(LOCK):
        d = config.read_json(_state_path(), {})
        d = d if isinstance(d, dict) else {}
        fn(d)
        now = time.time()
        for wid in [k for k, v in d.items() if not isinstance(v, dict) or now - float(v.get("until") or 0)
                    > (KEEP_S if v.get("summed_at") else 2 * KEEP_S)]:   # what was not summed up yet, a while more
            d.pop(wid, None)
        config.write_json(_state_path(), d)


# ── O5 · signals of a stolen account, when it opens ──────────────────────────
HOUR_SAMPLES_MIN = 10
HOUR_DAYS = 30


def _net(ip) -> str | None:
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if a.is_loopback:
        return "local"
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


def _session_origin(ses) -> str | None:
    """Where that audit session came from, asked to logind (its session id is the audit one)."""
    from arx import runcmd
    if type(ses) is not int or not runcmd.tool("loginctl"):
        return None
    try:
        r = runcmd.run(["loginctl", "show-session", str(ses), "-p", "RemoteHost", "--value"], capture_output=True,
                       text=True, timeout=5)
    except Exception:  # noqa: BLE001 - without logind, the origin is not known
        return None
    out = (r.stdout or "").strip() if r.returncode == 0 else ""
    return out or None


def _logins(user: str | None, days: int = 90) -> list[tuple[float, str | None]]:
    """(when, from where) of the logins of that account of the server, from wtmp (`last`)."""
    from arx import runcmd
    if not user or not runcmd.tool("last"):
        return []
    try:
        r = runcmd.run(["last", "-F", "-i", "-w", "-s", f"-{days}days", user], capture_output=True, text=True,
                       timeout=10)
    except Exception:  # noqa: BLE001 - without wtmp, no history
        return []
    out = []
    for ln in textlines(r.stdout or "")[:2000] if r.returncode == 0 else []:
        w = ln.split()
        if len(w) < 8 or w[0] != user:
            continue
        try:
            t = time.mktime(time.strptime(" ".join(w[3:8]), "%a %b %d %H:%M:%S %Y"))
        except ValueError:
            continue
        out.append((t, w[2] if w[2] not in ("0.0.0.0", ":0") else None))
    return out


def signals(w: dict, history: list[dict], logins: list[tuple[float, str | None]], origin: str | None) -> list[str]:
    """What raises the opening: an origin never seen for that person, an hour of the week with nothing of theirs in 30
    days (with enough to compare), a place none of their windows came from."""
    out = []
    t = float(w.get("since") or time.time())
    net = _net(origin) if origin else None
    nets = {_net(ip) for _t, ip in logins if ip} | {h.get("net") for h in history if h.get("net")}
    if net and net != "local" and nets and net not in nets:
        out.append("new_origin")
    past = [x for x, _ip in logins if t - HOUR_DAYS * 86400 <= x < t] + \
        [float(h.get("t") or 0) for h in history if t - HOUR_DAYS * 86400 <= float(h.get("t") or 0) < t]
    slot = lambda x: (time.localtime(x).tm_wday, time.localtime(x).tm_hour)   # noqa: E731
    if len(past) >= HOUR_SAMPLES_MIN and slot(t) not in {slot(x) for x in past}:
        out.append("unusual_hour")
    places = {h.get("net") for h in history if h.get("net")}
    if net and places and net not in places and "new_origin" not in out:
        out.append("new_place")
    return out


SIGNAL_TEXT = {"new_origin": N_("an origin never seen for that person"),
               "unusual_hour": N_("an hour with nothing of theirs in 30 days"),
               "new_place": N_("a place none of their windows came from")}


# ── O4 · whose is a finding, and its class ───────────────────────────────────
def _proc_session(pid) -> tuple[int, int] | None:
    try:
        with open(f"/proc/{int(pid)}/loginuid", encoding="ascii", newline="\n") as f:
            lu = int(f.read(32).strip())
        with open(f"/proc/{int(pid)}/sessionid", encoding="ascii", newline="\n") as f:
            ses = int(f.read(32).strip())
    except (OSError, ValueError, TypeError):
        return None
    return (lu, ses) if 0 <= lu < 4294967295 and 0 <= ses < 4294967295 else None


def _keys(f: dict) -> set[tuple[str, str]]:
    """What a finding is about: paths, units, ports, programs, accounts, packages."""
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    out = set()
    for k, kind in (("path", "path"), ("exe", "path"), ("unit", "unit"), ("port", "port"), ("package", "package"),
                    ("user", "account"), ("account", "account")):
        if t.get(k) not in (None, ""):
            out.add((kind, str(t[k])))
    item = str(f.get("item") or "")
    if item.startswith("/"):
        out.add(("path", item))
    elif item and f.get("kind") == "services":   # the set of units: its item is the unit
        out.add(("unit", item))
    return out


def _action_keys(a: dict) -> set[tuple[str, str]]:
    o = a.get("object") or {}
    out = set()
    for k, kind in (("path", "path"), ("unit", "unit"), ("port", "port"), ("package", "package"),
                    ("account", "account")):
        if o.get(k) not in (None, ""):
            out.add((kind, str(o[k])))
    return out


def whose(f: dict, w: dict, acts: list[dict]) -> bool:
    """Is this finding the work of that window's session? Its kernel session (from the finding or from a process it
    names), or an action of that session, while it was open, on the same object."""
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    mine = (w.get("loginuid"), w.get("ses"))
    if t.get("loginuid") is not None and t.get("ses") is not None:
        return (t.get("loginuid"), t.get("ses")) == mine
    pids = [t.get("pid")] + list((f.get("provenance") or {}).get("pids") or [])
    for pid in [p for p in pids if p is not None][:8]:
        s = _proc_session(pid)
        if s is not None:
            return s == mine
    keys = _keys(f)
    return bool(keys) and any(keys & _action_keys(a) for a in acts)


def _in_scope(f: dict, scope: dict, acts: list[dict]) -> bool:
    if not any(scope.get(k) for k in ("units", "paths", "packages")):
        return True
    keys = _keys(f) | {k for a in acts if _keys(f) & _action_keys(a) for k in _action_keys(a)}
    for kind, v in keys:
        if kind == "path" and any(v == p or v.startswith(p.rstrip("/") + "/") for p in scope.get("paths") or []):
            return True
        if kind == "unit" and any(v == u or (u.endswith("*") and v.startswith(u[:-1])) for u in scope.get("units") or []):
            return True
        if kind == "package" and any(v == q or (q.endswith("*") and v.startswith(q[:-1]))
                                     for q in scope.get("packages") or [] if q != "@upgrades"):
            return True
    return False


# where a unit goes before the one its package brought
UNIT_DIRS_FIRST = ("/etc/systemd/system.control", "/run/systemd/system.control", "/run/systemd/transient",
                   "/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system")


def _unit_of_package(unit: str) -> bool:
    """Is the unit that runs the one a package brought? A file of the same name that goes before it is not."""
    from arx.modules import contain, pkgdb
    name = re.sub(r"@[^/]*\.(?=[a-z]+$)", "@.", unit)   # an instance: the file is its template's
    for n in {unit, name}:
        for d in UNIT_DIRS_FIRST:
            p = f"{d}/{n}"
            if os.path.lexists(p):
                try:
                    if not pkgdb.owner(os.path.realpath(p)):
                        return False
                except Exception:  # noqa: BLE001 - not known: it is not taken as a package's
                    return False
    return contain._packaged_unit(name) is True


def classify(f: dict, w: dict, acts: list[dict]) -> str:
    """A, B, C or D for a finding raised while the window was open (see the classes above). In doubt, upwards."""
    from arx import kinds
    from arx.modules import response
    kind = str(f.get("kind") or "")
    if not whose(f, w, acts):
        return "D"
    if response.unequivocal(f) or kind in (kinds.tagged("hold") | kinds.tagged("kernel_cover")):
        return "A"
    if kind in B_KINDS:
        return "B"
    if kind not in kinds.tagged("window_work"):
        return "A"   # what is not in the table is as always
    t = f.get("target") if isinstance(f.get("target"), dict) else {}
    prov = f.get("provenance") or {}
    if kind == "listen_ports":
        work = str(t.get("exposed") or "") in ("127.0.0.1", "::1", "lo", "local", "loopback")
    elif kind == "services":
        unit = str(t.get("unit") or f.get("item") or "")
        work = bool(unit) and not any(a.get("what") == "service_create" and (a.get("object") or {}).get("unit") == unit
                                      for a in acts)
        work = work and any(a.get("what") in ("service_change", "service_cmd") for a in acts
                            if (a.get("object") or {}).get("unit") == unit) and _unit_of_package(unit)
    elif kind in ("executables", "unexpected_exec", "processes"):
        work = prov.get("verified") is True or (t.get("uid") not in (None, 0, "0"))
    elif kind == "account_level_changed":
        work = int(t.get("level") or 9) <= 2
    elif kind == "account_new":
        work = True
    elif kind == "protected_modified":
        p = str(t.get("path") or f.get("item") or "")
        work = bool(p) and _path_ok(p) is None
    else:
        work = False
    if not work:
        return "B"
    return "C" if _in_scope(f, w.get("scope") or {}, acts) else "D"


def _meet(ws: list[dict]) -> dict:
    """The records of the windows, with one made for each window seen for the first time: its signals, worked out from
    what came before it."""
    rec = load_state()
    new = {}
    for w in ws:
        wid = str(w["id"])
        if isinstance(rec.get(wid), dict):
            continue
        hist = [{"t": v.get("since"), "net": v.get("net")} for v in rec.values()
                if isinstance(v, dict) and v.get("account") == w.get("account")]
        origin = _session_origin(w.get("ses"))
        new[wid] = {**_record(w), "net": _net(origin) if origin else None,
                    "signals": signals(w, hist, _logins(_unix_user(w.get("loginuid"))), origin)}
        _met.add(wid)
    if new:
        def put(d):
            for wid, r in new.items():
                d.setdefault(wid, r)
        try:
            _update(put)
        except OSError:   # a full disk: what follows does not depend on it (nothing is kept out of the alerts then)
            pass
    return {**rec, **new}


def classify_sweep(findings: list[dict], outcomes: list[dict], now: float | None = None) -> None:
    """For the guardian, after each finding was handled as always: its class in the window of the session that did it.
    C is kept out of the separate alerts (it goes into the summary) unless the window has signals nobody confirmed; B
    is said at once to security whatever the threshold. Nothing is accepted and no detection is turned off. Only while
    the window is open: what comes after it closed is as always. And nothing is kept out that was not written down for
    the summary first."""
    now = time.time() if now is None else now
    ws = [w for w in windows() or [] if w.get("id") and _live(w, now)]
    if not ws:
        return
    from arx.modules import response
    acts_of = {}
    for w in ws:
        acts_of[w["id"]] = _session_actions(w, until=max(float(w.get("until") or 0), now))
    rec = _meet(ws)
    got: dict[str, dict] = {}
    quiet: list[tuple[dict, str]] = []
    full: set[str] = set()
    for f, o in zip(findings, outcomes):
        if str(f.get("kind") or "").startswith("work_window_"):
            continue
        for w in ws:
            cls = classify(f, w, acts_of[w["id"]])
            if cls == "D":
                continue
            r = rec.get(w["id"]) or {}
            # with signals nobody confirmed, or with its summary already said, nothing waits for the summary
            aloud = bool(r.get("signals")) and not w.get("confirmed") or bool(r.get("summed_at"))
            fp = o.get("fp") or response.fingerprint(f)
            had, mine = (rec.get(w["id"]) or {}).get("items") or {}, got.setdefault(w["id"], {})
            fits = fp in had or fp in mine or len(had.keys() | mine.keys()) < ITEMS_MAX
            if fits:
                mine[fp] = {**(had.get(fp) or {}), "cls": cls, "kind": f.get("kind"), "sev": f.get("sev"),
                            "detail": str(f.get("detail") or "")[:300],
                            "at": (had.get(fp) or {}).get("at") or now, "set": bool(f.get("set"))}
            else:   # the list of the window is full: said like any other
                full.add(w["id"])
            if cls == "C" and not aloud and fits:
                quiet.append((o, w["id"]))
            elif cls in ("B", "C"):
                f["window_class"] = cls
            f["detail"] = str(f.get("detail") or "") + " · " + tr("in the work window {id} of {account}", id=w["id"],
                                                                 account=printable(str(w.get("account") or "?")))
            break
    if got:
        def put(d):
            for wid, items in got.items():
                w = next(x for x in ws if x["id"] == wid)
                r = d.setdefault(wid, _record(w))
                r["items"] = {**(r.get("items") or {}), **items}
                if wid in full:
                    r["full"] = True
        _update(put)
    for o, wid in quiet:   # written down: from here on it is the summary that says it
        o["windowed"] = wid


def _record(w: dict) -> dict:
    return {k: w.get(k) for k in ("account", "loginuid", "ses", "since", "until", "reason", "scope")} | {"items": {}}


def _session_actions(w: dict, until: float | None = None) -> list[dict]:
    """What the window's session (its loginuid and audit session) did while it was open, from the action log."""
    from arx.modules import actionlog
    since = float(w.get("since") or 0)
    until = float(w.get("until") or 0) if until is None else until
    out = []
    for a in actionlog.read(None, since):
        who, t = a.get("who") or {}, (a.get("when") or {}).get("t")
        if who.get("loginuid") == w.get("loginuid") and who.get("ses") == w.get("ses") and \
                isinstance(t, (int, float)) and since <= t <= until:
            out.append(a)
    return out


def _alerts_between(since: float, until: float) -> list[str]:
    """The fingerprints of the high and critical findings Arx raised on the server while the window was open."""
    from arx.modules.response import findings_store
    out = []
    for fp, f in (findings_store.load_findings() or {}).items():
        if not isinstance(f, dict) or f.get("sev") not in ("high", "crit") or \
                str(f.get("kind") or "").startswith("work_window_"):
            continue
        first = f.get("first_seen") or f.get("at")
        try:
            t = float(first) if not isinstance(first, str) else time.mktime(time.strptime(first[:19],
                                                                                         "%Y-%m-%dT%H:%M:%S"))
        except (TypeError, ValueError):
            continue
        if since <= t <= until:
            out.append(str(fp))
    return out


HOW = {None: N_("it expired"), "session": N_("closed from its session"), "another": N_("another one was opened"),
       "contained": N_("the account was contained"), "session_ended": N_("its session ended"),
       "codes_revoked": N_("the codes of its Arx account were taken back"),
       RESTARTED: N_("Arx or the server restarted, and a window does not outlive that")}


def summary(w: dict, rec: dict | None = None) -> str:
    """The summary of a closed work window: who, why, when, how it closed, what its session did by kind (never paths,
    keys or addresses), what of it is proposed, what was said at once, and which high alerts were that session's."""
    from arx.modules import actionlog
    rec = rec or {}
    acts = _session_actions(w)
    by = actionlog.by_kind(acts)
    user = _unix_user(w.get("loginuid")) or str(w.get("loginuid"))
    how = w.get("closed_by")
    how_text = tr(HOW[how]) if how in HOW else tr("closed by {name}", name=printable(str(how)))
    lines = [tr("Work window {id} of {account} ({user}) closed: {how} · {since}–{until} UTC · for: {reason}",
                id=w.get("id"), account=printable(str(w.get("account") or "?")), user=printable(user), how=how_text,
                since=_clock(float(w.get("since") or 0)), until=_clock(float(w.get("until") or 0)),
                reason=printable(str(w.get("reason") or "")))]
    if rec.get("signals"):
        lines.append(tr("Signals when it opened: {s}", s=", ".join(tr(SIGNAL_TEXT[x]) for x in rec["signals"]
                                                                  if x in SIGNAL_TEXT))
                     + ("" if not w.get("confirmed") else " · " + tr("confirmed by {name}",
                                                                      name=printable(str(w["confirmed"])))))
    if by:
        lines.append(tr("Its session did {n} action(s): {kinds}", n=sum(s + x for _k, s, x in by),
                        kinds=", ".join(f"{tr(k)} {s + x}" for k, s, x in by)))
    else:
        lines.append(tr("Its session did nothing Arx records."))
    items = rec.get("items") or {}
    n = {c: sum(1 for i in items.values() if i.get("cls") == c) for c in "ABC"}
    if n["C"]:
        lines.append(tr("Proposed as acceptable: {n} (nothing is accepted by itself)", n=n["C"]))
    if n["B"] or n["A"]:
        lines.append(tr("Said at once: {b} dangerous, {a} handled as an attack", b=n["B"], a=n["A"]))
    alerts = _alerts_between(float(w.get("since") or 0), float(w.get("until") or 0))
    if alerts:
        ours = sum(1 for fp in alerts if fp in items)
        lines.append(tr("High or critical alerts while it was open: {mine} of that session, {other} not", mine=ours,
                        other=len(alerts) - ours))
    if rec.get("full"):
        lines.append(tr("There was more than the {n} its list keeps: the rest was said as any other alert", n=ITEMS_MAX))
    if items:
        lines.append(tr("To review and accept, on the server:  sudo arx window review {id}", id=w.get("id")))
    lines.append(tr("The detail, on the server:  arx users actions {user}", user=printable(user)))
    return "\n".join(lines)


def _outlived(w: dict, now: float) -> dict:
    """A window opened under a guardian of before: a restart closes it (asked to the gate, which closes it for the
    guardian and nobody else)."""
    r = _ask({"op": "work_close", "id": w["id"], "by": RESTARTED}) or {}
    return {**w, "until": min(float(w.get("until") or now), now), "closed_by": RESTARTED} if r.get("ok") else w


def _lost(wid: str, r: dict, now: float, silent: bool) -> dict:
    """The window of a record the gate no longer has (it restarted, or the server did), closed: at its time or now,
    and never after the server started again (the numbers of its session are given to others then)."""
    from arx.modules import opwrites
    since, until = float(r.get("since") or 0), min(float(r.get("until") or now), now)
    boot = now - opwrites.boot_now()
    if since < boot < until:
        until = boot
    return {**{k: r.get(k) for k in ("account", "loginuid", "ses", "since", "reason", "scope")}, "id": wid,
            "until": until, "closed_by": None if silent else RESTARTED}


def findings(now: float | None = None) -> list[dict]:
    """For the guardian's sweep: each work window when it opens (said at once, with «contain the account» and «close
    the window», higher with signals of a stolen account) and, once it has closed, its summary: also of the one a
    restart of the gate, of the guardian or of the server ended. The same window gives the same fingerprint every
    sweep: it is said once."""
    now = time.time() if now is None else now
    out = []
    known = windows()
    ws = [w for w in known or [] if w.get("id")]
    rec = _meet(ws)
    ended = []
    for w in ws:
        wid = str(w["id"])
        if _live(w, now) and wid not in _met:
            w = _outlived(w, now)
        if not _live(w, now):
            ended.append(w)
            continue
        r = rec[wid]
        user = _unix_user(w.get("loginuid"))
        sig = [tr(SIGNAL_TEXT[x]) for x in r.get("signals") or [] if x in SIGNAL_TEXT]
        out.append({"kind": "work_window_opened", "sev": "high" if sig and not w.get("confirmed") else "med",
                    "detail": tr("{account} ({user}) opened a work window until {until} UTC for: {reason} · scope: "
                                 "{scope}", account=printable(str(w.get("account") or "?")),
                                 user=printable(str(user or w.get("loginuid"))), until=_clock(float(w["until"])),
                                 reason=printable(str(w.get("reason") or "")), scope=_scope_text(w.get("scope") or {}))
                    + ("" if not sig else " · ⚠ " + ", ".join(sig)),
                    "target": _target(wid, w), "fp_key": f"work_window_opened|{wid}"})
    have = {str(w["id"]) for w in ws}
    ended += [_lost(wid, r, now, known is None) for wid, r in rec.items()
              if isinstance(r, dict) and wid not in have and not r.get("summed_at")
              and (known is not None or now - float(r.get("until") or 0) > SILENT_S)]
    done = {}
    for w in ended:
        wid = str(w["id"])
        if not rec[wid].get("summed_at") and wid not in _summaries:
            done[wid] = {"summed_at": now, "summary": summary(w, rec[wid]), "until": float(w.get("until") or now)}
    if done:
        def put(d):
            for wid, x in done.items():
                d.setdefault(wid, rec[wid]).update(x)
        try:
            _update(put)
        except OSError:
            _summaries.update(done)   # said all the same, from memory
    for wid, r in rec.items():
        r = {**r, **(done.get(wid) or _summaries.get(wid) or {})} if isinstance(r, dict) else {}
        if r.get("summed_at") and 0 <= now - float(r["summed_at"]) < SUMMARY_KEEP_S:
            out.append({"kind": "work_window_closed", "sev": "med", "detail": str(r.get("summary") or ""),
                        "target": _target(wid, r), "fp_key": f"work_window_closed|{wid}"})
    return out


def _target(wid: str, w: dict) -> dict:
    return {"user": _unix_user(w.get("loginuid")), "account": w.get("account"), "window": wid,
            "loginuid": w.get("loginuid"), "ses": w.get("ses")}


# ── O7 · review and accept, on the server ────────────────────────────────────
def review_list(wid: str) -> tuple[list[tuple[str, dict]], str]:
    """The proposed (C) and the dangerous (B) of a window, numbered as shown, and the witness of that exact list."""
    r = load_state().get(wid) or {}
    items = sorted(((fp, i) for fp, i in (r.get("items") or {}).items() if i.get("cls") in ("B", "C")
                    and not i.get("accepted")), key=_review_order)
    return items, _witness(items)


def _review_order(x: tuple[str, dict]):
    return x[1].get("cls") != "C", float(x[1].get("at") or 0)


def _witness(items: list[tuple[str, dict]]) -> str:
    body = json.dumps([[fp, i.get("cls")] for fp, i in items], separators=(",", ":"))
    return hashlib.sha256(body.encode()).hexdigest()[:12]


def _review(wid: str) -> int:
    items, witness = review_list(wid)
    r = load_state().get(wid)
    if r is None:
        print("⚠ " + error_text("none"))
        return 1
    print(tr("▸ Work window {id} of {account} · for: {reason}", id=wid, account=printable(str(r.get("account") or "?")),
             reason=printable(str(r.get("reason") or ""))))
    if not items:
        print(tr("  Nothing left to review in it."))
        return 0
    for n, (fp, i) in enumerate(items, 1):
        mark = tr("proposed") if i.get("cls") == "C" else tr("dangerous: only one by one")
        print(f"  {n:>3}. [{mark}] {printable(str(i.get('detail') or ''))}  ({fp})")
    print(tr("\n  Accept by number:  sudo arx window accept {id} 1,3   ·   all that is proposed in this exact list:  "
             "sudo arx window accept {id} --all {w}", id=wid, w=witness))
    return 0


def _accept(wid: str, numbers: str, witness: str | None) -> int:
    """Accepting is what it always is (decide, by fingerprint): the window only gathers it."""
    from arx import accounts
    from arx.modules import response
    items, now_witness = review_list(wid)
    if witness is not None:
        if witness != now_witness:
            print(tr("⚠ The list changed since you saw it: look at it again (sudo arx window review {id}).", id=wid))
            return 1
        chosen = [x for x in items if x[1].get("cls") == "C"]   # what is dangerous, only one by one
    else:
        try:
            picks = sorted({int(x) for x in str(numbers or "").split(",") if x.strip()})
        except ValueError:
            picks = []
        if not picks or any(not 1 <= p <= len(items) for p in picks):
            print(tr("⚠ Give the numbers of  sudo arx window review {id}  (for example 1,3).", id=wid))
            return 1
        chosen = [items[p - 1] for p in picks]
    if not chosen:
        print(tr("  Nothing to accept."))
        return 0
    who = accounts.authorize("decide", f"window accept {printable(wid)[:16]} {len(chosen)}")
    if not who:
        return 1
    done = []
    for fp, i in chosen:
        msg = response.accept(fp, by=who)
        print(("✓ " if msg else "· ") + (printable(msg) if msg else tr("{detail}: not something Arx accepts here; it "
                                                                         "follows its own path (arx findings)",
                                                                         detail=printable(str(i.get("detail") or ""))[:120])))
        if msg:
            done.append(fp)
    if done:
        def put(d):
            for fp in done:
                ((d.get(wid) or {}).get("items") or {}).get(fp, {})["accepted"] = who
        _update(put)
    return 0 if done else 1


# ── 0.1.3 (F5): the windows in the chat ──────────────────────────────────────
def chat_windows(now: float | None = None) -> str:
    """`/window`: the work windows open now, one line each."""
    from arx.redact import for_chat
    now = time.time() if now is None else now
    ws = [w for w in (_ask({"op": "work_list"}) or {}).get("windows") or [] if float(w.get("until") or 0) > now]
    if not ws:
        return tr("No work window is open.")
    lines = [tr("▸ Arx: work windows open now ({n})", n=len(ws))]
    for w in ws:
        lines.append(for_chat(tr("· {id} · {account} · until {until} UTC · {reason} · scope: {scope}", id=w.get("id"),
                                 account=w.get("account"), until=_clock(float(w.get("until") or 0)),
                                 reason=w.get("reason") or "", scope=_scope_text(w.get("scope") or {}))))
    lines.append(tr("Close one:  /window close <id>"))
    return "\n".join(lines)


def chat_mine(account: str | None, now: float | None = None) -> str:
    """`/operator`: the work windows of the Arx account of whoever writes (open now and of the last day)."""
    from arx.redact import for_chat
    now = time.time() if now is None else now
    if not account:
        return tr("This chat is not linked to an Arx account: there is no window of yours to see.")
    ws = [w for w in (_ask({"op": "work_list"}) or {}).get("windows") or [] if w.get("account") == account]
    lines = [tr("▸ Arx: the work windows of {account}", account=for_chat(account))]
    for w in ws:
        state = tr("open until {until} UTC", until=_clock(float(w.get("until") or 0))) \
            if float(w.get("until") or 0) > now and not w.get("closed_by") else tr("closed, the window")
        lines.append(for_chat(f"· {w.get('id')} · {state} · {w.get('reason') or ''}"))
    if not ws:
        lines.append(tr("  None in the last day."))
    lines.append(tr("A window is opened from the session it belongs to, on the server, with your code:  sudo arx "
                    "window open --reason \"…\" --for 2h  ·  close one from here:  /operator close <id>"))
    return "\n".join(lines)


CHAT_REVIEW_MAX = 30   # what a message of the chat shows of a window at a time


def _chat_pages(wid: str) -> dict[int, list[tuple[str, dict]]]:
    """What a window has to review, in the pages a chat shows, without what was accepted already. The pages do not move
    when something of another one is accepted; an empty one is not there."""
    r = load_state().get(wid) or {}
    every = sorted(((fp, i) for fp, i in (r.get("items") or {}).items() if i.get("cls") in ("B", "C")), key=_review_order)
    pages = {n // CHAT_REVIEW_MAX + 1: every[n:n + CHAT_REVIEW_MAX] for n in range(0, len(every), CHAT_REVIEW_MAX)}
    left = {n: [x for x in p if not x[1].get("accepted")] for n, p in pages.items()}
    return {n: p for n, p in left.items() if p}


def _page_of(ref: str) -> tuple[str, int, dict[int, list[tuple[str, dict]]]]:
    """«<window>» or «<window>:<page>» → the window, the page to show (that one, or the next with something) and all."""
    wid, _, n = str(ref).partition(":")
    pages = _chat_pages(wid)
    n = int(n) if n.isdigit() else 1
    return wid, next((p for p in sorted(pages) if p >= n), min(pages, default=0)), pages


def chat_review(ref: str) -> str:
    """«See the list»: what a window proposes and what was said at once, by kind and numbered as on the server, a page
    at a time and saying how much is left out of it (accepting what a page proposes is a request, confirmed from
    somewhere else)."""
    from arx.redact import for_chat
    wid, page, pages = _page_of(ref)
    if not pages:
        return tr("Nothing left to review in the window {id}.", id=for_chat(wid))
    number = {fp: n for n, (fp, _i) in enumerate(review_list(wid)[0], 1)}
    shown, total = pages[page], len(number)
    lines = [tr("▸ Window {id}: {n} to review (witness {w})", id=for_chat(wid), n=total, w=_witness(shown))]
    for fp, i in shown:
        mark = tr("proposed") if i.get("cls") == "C" else tr("dangerous: only one by one")
        lines.append(f"  {number[fp]}. [{mark}] " + for_chat(str(i.get("kind") or "?")) + f" ({i.get('sev') or '?'})")
    if len(shown) < total:
        lines.append(tr("  Shown: {n} of {total}. Accepting from here takes only what this message proposes.",
                        n=len(shown), total=total))
    lines.append(tr("The detail and one by one, on the server:  sudo arx window review {id}", id=for_chat(wid)))
    return "\n".join(lines)


def chat_review_offers(ref: str) -> list[dict]:
    """The buttons under a page of the list, once it has been shown: accept what it proposes, and the next page."""
    wid, page, pages = _page_of(ref)
    out = []
    if any(i.get("cls") == "C" for _fp, i in pages.get(page) or []):
        out.append({"action": "window_accept", "ref": f"{wid}:{_witness(pages[page])}"})
    following = [n for n in pages if n > page]
    if following:
        out.append({"action": "window_list", "ref": f"{wid}:{min(following)}", "text": tr("📋 See the next ones")})
    return out


def accept_all(wid: str, witness: str, by: str) -> tuple[bool, str]:
    """All that is proposed (C) in the exact page of the list someone saw, accepted the way it always is, by `by`."""
    from arx.modules import response
    seen = next((p for p in _chat_pages(wid).values() if _witness(p) == witness), None)
    if seen is None:
        return False, tr("The list changed since it was seen: nothing was accepted. Look at it again.")
    chosen = [(fp, i) for fp, i in seen if i.get("cls") == "C"]
    done = [fp for fp, _i in chosen if response.accept(fp, by=by)]
    if done:
        def put(d):
            for fp in done:
                ((d.get(wid) or {}).get("items") or {}).get(fp, {})["accepted"] = by
        _update(put)
    return bool(done), tr("Accepted {n} of {m} proposed in the window {id}; the rest follows its own path.",
                          n=len(done), m=len(chosen), id=wid)


def chat_close(wid: str, account: str | None, by: str, may) -> tuple[bool, str]:
    """Closing a window from a channel, in the name of the Arx account of whoever asks: its own, with «window»; the one
    of another, with «decide». `may(perm)`: None, or why not."""
    if may("decide"):
        if (no := may("window")):
            return False, no
        r = _ask({"op": "work_list"}) or {}
        owner = next((w.get("account") for w in r.get("windows") or [] if w.get("id") == wid), None)
        if owner is None:
            return False, tr("That work window was already closed.")
        if not account or owner != account:
            return False, tr("That work window is not yours: whoever looks after security closes it with  /window close "
                             "<id>")
    if (_ask({"op": "work_close", "id": wid, "by": by}) or {}).get("ok"):
        return True, tr("✓ Work window {id} closed. Its summary goes to whoever looks after security.", id=wid)
    return False, tr("That work window was already closed.")


def may_of(by: str):
    """`may` for chat_close, from who presses a button («telegram:<account>», «console:<account>»)."""
    from arx import accounts

    def may(perm: str) -> str | None:
        if not accounts.exist():
            return None
        name = account_of(by)
        if perm in accounts.perms_of(accounts.load()["accounts"].get(name or "")):
            return None
        return tr("the account {a} has no «{p}» permission", a=name or "—", p=perm)
    return may


def account_of(by: str) -> str | None:
    return str(by).partition(":")[2] or None
