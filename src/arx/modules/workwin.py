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
import json
import os
import re
import time

from arx.i18n import N_, tr
from arx.redact import printable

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


def _ask(req: dict):
    from arx.modules import selfprotect
    return selfprotect.ask_gate(req, limit=1 << 18)


def windows() -> list[dict]:
    """The work windows the gate knows (open and closed), as the guardian gets them."""
    r = _ask({"op": "windows"}) or {}
    return [w for w in r.get("windows") or [] if isinstance(w, dict) and w.get("kind") == "work"]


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
        ws = [w for w in windows() if float(w.get("until") or 0) > now]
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
SUMMARY_KEEP_S = 86400   # a window closed longer ago than this is not summed up again
_summaries: dict[str, str] = {}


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


def _session_actions(w: dict) -> list[dict]:
    """What the window's session (its loginuid and audit session) did while it was open, from the action log."""
    from arx.modules import actionlog
    since, until = float(w.get("since") or 0), float(w.get("until") or 0)
    out = []
    for a in actionlog.read(None, since):
        who, t = a.get("who") or {}, (a.get("when") or {}).get("t")
        if who.get("loginuid") == w.get("loginuid") and who.get("ses") == w.get("ses") and \
                isinstance(t, (int, float)) and since <= t <= until:
            out.append(a)
    return out


def _alerts_between(since: float, until: float) -> int:
    """The high and critical findings Arx raised on the server while the window was open (not only that session's)."""
    from arx.modules.response import findings_store
    n = 0
    for f in (findings_store.load_findings() or {}).values():
        if not isinstance(f, dict) or f.get("sev") not in ("high", "crit") or \
                str(f.get("kind") or "").startswith("work_window_"):
            continue
        first = f.get("first_seen") or f.get("at")
        try:
            t = float(first) if not isinstance(first, str) else time.mktime(time.strptime(first[:19],
                                                                                         "%Y-%m-%dT%H:%M:%S"))
        except (TypeError, ValueError):
            continue
        n += since <= t <= until
    return n


HOW = {None: N_("it expired"), "session": N_("closed from its session"), "another": N_("another one was opened"),
       "contained": N_("the account was contained")}


def summary(w: dict) -> str:
    """The summary of a closed work window: who, why, when, how it closed, what its session did by kind (never paths,
    keys or addresses) and the alerts while it was open."""
    from arx.modules import actionlog
    acts = _session_actions(w)
    by = actionlog.by_kind(acts)
    user = _unix_user(w.get("loginuid")) or str(w.get("loginuid"))
    how = w.get("closed_by")
    how_text = tr(HOW[how]) if how in HOW else tr("closed by {name}", name=printable(str(how)))
    lines = [tr("Work window {id} of {account} ({user}) closed: {how} · {since}–{until} UTC · for: {reason}",
                id=w.get("id"), account=printable(str(w.get("account") or "?")), user=printable(user), how=how_text,
                since=_clock(float(w.get("since") or 0)), until=_clock(float(w.get("until") or 0)),
                reason=printable(str(w.get("reason") or "")))]
    if by:
        lines.append(tr("Its session did {n} action(s): {kinds}", n=sum(s + x for _k, s, x in by),
                        kinds=", ".join(f"{tr(k)} {s + x}" for k, s, x in by)))
    else:
        lines.append(tr("Its session did nothing Arx records."))
    alerts = _alerts_between(float(w.get("since") or 0), float(w.get("until") or 0))
    if alerts:
        lines.append(tr("While it was open, Arx raised {n} high or critical alert(s) on the server: /findings", n=alerts))
    lines.append(tr("The detail, on the server:  arx users actions {user}", user=printable(user)))
    return "\n".join(lines)


def findings(now: float | None = None) -> list[dict]:
    """For the guardian's sweep: each work window when it opens (said at once, with «contain the account») and, once
    it has closed, its summary. The same window gives the same fingerprint every sweep: it is said once."""
    now = time.time() if now is None else now
    out = []
    for w in windows():
        wid = str(w.get("id") or "")
        if not wid:
            continue
        user = _unix_user(w.get("loginuid"))
        until = float(w.get("until") or 0)
        target = {"user": user, "account": w.get("account"), "window": wid, "loginuid": w.get("loginuid"),
                  "ses": w.get("ses")}
        if until > now:
            out.append({"kind": "work_window_opened", "sev": "med",
                        "detail": tr("{account} ({user}) opened a work window until {until} UTC for: {reason} · scope: "
                                     "{scope}", account=printable(str(w.get("account") or "?")),
                                     user=printable(str(user or w.get("loginuid"))), until=_clock(until),
                                     reason=printable(str(w.get("reason") or "")),
                                     scope=_scope_text(w.get("scope") or {})),
                        "target": target, "fp_key": f"work_window_opened|{wid}"})
        elif now - until < SUMMARY_KEEP_S:
            text = _summaries.get(wid)
            if text is None:
                text = _summaries[wid] = summary(w)
            out.append({"kind": "work_window_closed", "sev": "med", "detail": text, "target": target,
                        "fp_key": f"work_window_closed|{wid}"})
    return out
