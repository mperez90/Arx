"""What each account usually does, and the visit that does not look like it (0.1.3, B49).

An account that enters from where it always does, and then does what it never did: another hour, its first order as
root of that kind, programs from a folder it never used, a machine it never went to. One of those alone is an ordinary
day. Two different kinds of them within a week are one step in the 90-day book (riskbook), where they count together
with whatever else happened to that account.

What is usual is not kept anywhere else: it is worked out from the action log (chained and sealed, 90 days), read once
in short stretches after Arx starts, and kept up with what each sweep writes there. Only what the kernel ties to a
login session counts, and what a person does inside a change window of an Arx account is never strange.

accounts.unusual_visit says what else to do when such a visit also gives orders as root, or the account administers the
server: `book` (nothing else), `ask` (it asks on the channels, «it is legitimate» or «contain») or `hold` (it asks, and
if nobody answers in a few minutes the sessions of the account are frozen until somebody does)."""
from __future__ import annotations

import collections
import datetime
import os
import re
import threading
import time

from arx import config
from arx.i18n import tr
from arx.redact import printable

KEEP_DAYS = 90
GROUPS = ("priv", "program", "dest", "hour")
KEYS_MAX = {"priv": 256, "program": 128, "dest": 512}
ACCOUNTS_MAX = 1024
SPAN_DAYS = 14          # an account is judged once Arx has known its work for this long…
ACTIVE_DAYS = 5         # …and it worked on this many days before
HOUR_DAYS = 10          # its hours need more days to be known
WEEK = 7                # the first times of these days are looked at together
NEED = 2                # different kinds of them
VARIED_DAYS = 3         # an account that had first times of a kind on this many days, before this week, varies in it
VARIED_BACK = 60
NEWS_MAX = 400
OPEN_MAX = 128          # files of the log held open while they are read; the older ones, one at a time
LOAD_S = 0.2            # reading the log after a start, per sweep
WAIT_MAX = 5000
DEST_AGAIN_S = 30 * 86400   # a machine the account already went to is written again after this long
DEST_DAY_MAX = 64           # and no more new ones than these, per account and day
MANY = "*"
HOLD_S = 300.0
FACT = "unusual_visit"
MODES = ("book", "ask", "hold")
_FACT_RE = re.compile(FACT + r"~([0-9a-f]{10})")

_lock = threading.Lock()


def _blank() -> dict:
    return {"acc": collections.OrderedDict(), "gen": None, "ready": False, "since": None,
            "wait": collections.deque(maxlen=WAIT_MAX), "fresh": {}, "out": {}}


_S = _blank()


def reset() -> None:
    _S.clear()
    _S.update(_blank())


def mode(cfg: dict | None = None) -> str:
    cfg = config.load_config() if cfg is None else cfg
    a = cfg.get("accounts") if isinstance(cfg.get("accounts"), dict) else {}
    v = a.get(FACT)
    return v if v in MODES else "book"


# ── what an action says about the account ────────────────────────────────────
def folder_of(path: str) -> str:
    """The folder a program is usual in: a scratch folder as a whole (its subfolders have a new name each time), the
    first two levels of the others."""
    from arx.modules import sessexec
    for zone in sessexec.DROP_ZONES:
        if path.startswith(zone):
            return zone.rstrip("/")
    return "/" + "/".join(os.path.dirname(path).split("/")[1:3])


def _key(what: str, obj: dict) -> tuple[str, str] | None:
    if what == "sudo":
        first = str(obj.get("command") or "").split(" ", 1)[0]
        return ("priv", os.path.basename(first)[:64]) if os.path.basename(first) else None
    if what == "su":
        return "priv", f"su {str(obj.get('account') or '?')[:40]}"
    if what == "exec_file":
        path = str(obj.get("path") or "")
        return ("program", folder_of(path)[:200]) if path.startswith("/") else None
    if what == "ssh_out":
        host = str(obj.get("host") or "")
        return ("dest", host[:253]) if host else None
    return None


def _event(a: dict) -> tuple | None:
    """(account, when, (kind, what) or None, inside a change window) of an action of a login session, or None."""
    from arx.modules import actionlog
    who = a.get("who")
    if a.get("kind") != "action" or not isinstance(who, dict) or who.get("service") or \
            a.get("certainty") != actionlog.STRONG or a.get("what") == "many":
        return None
    name, t, obj = who.get("user"), (a.get("when") or {}).get("t"), a.get("object")
    if who.get("loginuid") is None or not isinstance(name, str) or not name or not isinstance(t, (int, float)):
        return None
    return name, float(t), _key(str(a.get("what")), obj if isinstance(obj, dict) else {}), bool(who.get("arx_account"))


# ── what is usual ────────────────────────────────────────────────────────────
def _account(name: str) -> dict:
    a = _S["acc"].get(name)
    if a is None:
        a = _S["acc"][name] = {"days": set(), "hours": {}, "priv": {}, "program": {}, "dest": {}, "news": [],
                               "step": 0, "asked": 0}
        while len(_S["acc"]) > ACCOUNTS_MAX:
            _S["acc"].popitem(last=False)
    else:
        _S["acc"].move_to_end(name)
    return a


def _ripe(a: dict, group: str, day: int, t: float) -> bool:
    before = [d for d in a["days"] if 0 < day - d <= KEEP_DAYS]
    if len(before) < (HOUR_DAYS if group == "hour" else ACTIVE_DAYS) or day - min(before) < SPAN_DAYS:
        return False
    # the machines an account goes to are written since this version: until then all of them look new
    return group != "dest" or (_S["since"] is not None and t - _S["since"] >= SPAN_DAYS * 86400)


def _varied(a: dict, group: str, day: int) -> bool:
    return len({d for d, _t, g, _k in a["news"] if g == group and WEEK < day - d <= VARIED_BACK}) >= VARIED_DAYS


def _take(ev: tuple) -> dict | None:
    """One action more: what is usual learns it. The visit it completes, if any: {step, ask, news}."""
    name, t, got, vouched = ev
    a = _account(name)
    lt = time.localtime(t)
    day, hour = datetime.date(lt.tm_year, lt.tm_mon, lt.tm_mday).toordinal(), lt.tm_hour
    old, new = t - KEEP_DAYS * 86400, []
    if got is not None:
        group, key = got
        seen = a[group]
        if seen.pop(key, 0) < old:
            new.append((group, key))
        seen[key] = t
        if len(seen) > KEYS_MAX[group]:
            del seen[next(iter(seen))]
        if all(a["hours"].get((hour + i) % 24, 0) < old for i in (-1, 0, 1)):
            new.append(("hour", f"{hour:02d}:00"))
    a["hours"][hour] = max(t, a["hours"].get(hour, 0))
    if day not in a["days"]:
        a["days"].add(day)
        a["days"] = {d for d in a["days"] if day - d <= KEEP_DAYS}
        a["news"] = [n for n in a["news"] if day - n[0] <= VARIED_BACK]
    if vouched:
        return None
    new = [n for n in new if _ripe(a, n[0], day, t)]
    if not new:
        return None
    a["news"] = (a["news"] + [(day, t, g, k) for g, k in new])[-NEWS_MAX:]
    odd = [n for n in a["news"] if 0 <= day - n[0] < WEEK and not _varied(a, n[2], day)]
    today = [n for n in odd if n[0] == day]
    if not today or len({n[2] for n in odd}) < NEED:
        return None
    out = {"user": name, "t": t, "day": day, "step": a["step"] != day, "ask": False,
           "news": [(g, k) for _d, _t, g, k in odd], "today": sorted({n[2] for n in today})}
    a["step"] = day
    if len(out["today"]) >= NEED and a["asked"] != day and ("priv" in out["today"] or _level(name) >= 3):
        a["asked"], out["ask"] = day, True
    return out if out["step"] or out["ask"] else None


def _level(name: str) -> int:
    from arx.modules import users
    acc = users.load_known().get("accounts")
    e = acc.get(name) if isinstance(acc, dict) else None
    v = e.get("level") if isinstance(e, dict) else None
    return v if type(v) is int else 0


# ── from the log, after a start ──────────────────────────────────────────────
def _replay(now: float):
    """The actions of the log, oldest first, up to where it is now (what is written while it is being read waits)."""
    from arx.modules import logchain
    from arx.modules import actionlog
    live = actionlog.live_path()
    # opened now, read later: by then a file may have another name, or be gone
    tail = _opened(live)
    closed = [p for p in actionlog.files() if p != live]
    held = [f for p in closed[-OPEN_MAX:] if (f := _opened(p)) is not None]
    try:
        left, me = 0, None
        if tail:
            info = os.fstat(tail.fileno())
            left, me = info.st_size, (info.st_dev, info.st_ino)
        for path in closed[:-OPEN_MAX]:
            yield from actionlog._lines(path)
        for f in held:
            info = os.fstat(f.fileno())
            if (info.st_dev, info.st_ino) == me:
                continue   # the live file, closed between one line and the other
            for raw in f:
                yield logchain.parse(raw.rstrip(b"\n"))
            f.close()
        for raw in tail or ():
            left -= len(raw)
            if left < 0:
                break
            yield logchain.parse(raw.rstrip(b"\n"))
    finally:
        for f in (tail, *held):
            if f:
                f.close()


def _opened(path):
    try:
        return open(path, "rb")   # noqa: SIM115 - the one who asks closes it
    except OSError:
        return None


def _load(now: float, budget: float = LOAD_S) -> bool:
    if _S["ready"]:
        return True
    if _S["gen"] is None:
        _S["gen"] = _replay(now)
    end, old = time.monotonic() + budget, now - KEEP_DAYS * 86400
    for n, obj in enumerate(_S["gen"]):
        ev = _event(obj) if isinstance(obj, dict) else None
        if ev is not None and old <= ev[1] <= now:
            _take(ev)
        if n % 64 == 63 and time.monotonic() > end:
            return False
    _S.update(ready=True, gen=None)
    return True


# ── the machines an account goes to ──────────────────────────────────────────
def new_dest(name: str | None, host: str, t: float) -> str | None:
    """Whether this ssh is a line in the log: the host, the first time the account goes there (or the first in a
    month); MANY once, past DEST_DAY_MAX in a day; None for what is known."""
    if not name:
        return host
    with _lock:
        if t - _S["fresh"].get((name, host), 0) < DEST_AGAIN_S:
            return None
        a = _S["acc"].get(name)
        if a is not None and t - a["dest"].get(host, 0) < DEST_AGAIN_S:
            return None
        day = int(t // 86400)
        n = _S["out"].get(name, (0, 0))
        n = n[1] + 1 if n[0] == day else 1
        if len(_S["out"]) >= ACCOUNTS_MAX and name not in _S["out"]:
            _S["out"].clear()
        _S["out"][name] = (day, n)
        if n > DEST_DAY_MAX:
            return MANY if n == DEST_DAY_MAX + 1 else None
        if len(_S["fresh"]) >= WAIT_MAX:
            _S["fresh"].clear()
        _S["fresh"][(name, host)] = t
        return host


# ── from the collector of the action log ─────────────────────────────────────
def observe(acts: list[dict], st: dict, now: float | None = None) -> list[dict]:
    """What this sweep adds to the log, before it is written: a visit that does not look like the account is a step in
    the book and a line in the incident log, once a day; the one worth a question waits in `st` for findings()."""
    now = time.time() if now is None else now
    since = st.setdefault("ssh_since", now)
    with _lock:
        _S["since"] = since if isinstance(since, (int, float)) and since <= now else now
        ready = _load(now)          # before what is new: it is not in the log yet
        _S["wait"].extend(ev for a in acts if (ev := _event(a)) is not None)
        if not ready:
            return []
        evs, _S["fresh"] = sorted(_S["wait"], key=lambda e: e[1]), {}
        _S["wait"].clear()
        visits = [v for ev in evs if (v := _take(ev)) is not None]
        for v in visits:   # and what the same sweep brings after it
            odd = [n for n in _account(v["user"])["news"] if 0 <= v["day"] - n[0] < WEEK]
            v["news"], v["today"] = [n[2:] for n in odd], sorted({n[2] for n in odd if n[0] == v["day"]})
    if visits:
        _write(visits, st, now)
    return visits


def _said(news: list) -> str:
    texts = {"priv": lambda k: tr("as root for the first time: {what}", what=k),
             "program": lambda k: tr("programs from {folder}", folder=k),
             "dest": lambda k: tr("many machines on the same day") if k == MANY else tr("ssh to {host}", host=k),
             "hour": lambda k: tr("work at {hour}", hour=k)}
    shown = [texts[g](printable(k)) for g, k in dict.fromkeys(news)]
    return "; ".join(shown[:8]) + (tr(" and {n} more", n=len(shown) - 8) if len(shown) > 8 else "")


def _write(visits: list[dict], st: dict, now: float) -> None:
    from arx.modules import response, riskbook
    steps = []
    waiting = st.get("unusual") if isinstance(st.get("unusual"), dict) else {}
    st["unusual"] = {n: e for n, e in waiting.items() if isinstance(e, dict) and now - float(e.get("t") or 0) < 86400}
    for v in visits:
        fp, what = riskbook.digest(f"account_habit|{v['user']}|{v['day']}"), _said(v["news"])
        if v["step"]:
            steps.append({"subject": f"user:{v['user']}", "cls": "access", "kind": "account_habit", "sev": 2, "fp": fp,
                          "at": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(v["t"]))})
            response.record({"kind": "account_habit", "sev": "info", "target": {"user": v["user"], "fp": fp},
                             "detail": tr("account {user} did several things it had never done, within a week: {list}. "
                                          "Nothing to do on its own: it is kept with the history of that account",
                                          user=printable(v["user"]), list=what)})
        if v["ask"]:
            st["unusual"][v["user"]] = {"fp": fp, "t": now, "what": what}
    if steps:
        riskbook.add(steps, now)


# ── the second step, when it is asked for ────────────────────────────────────
def _answerable(cfg: dict) -> bool:
    """Is there a way to answer that is not a session of the server itself?"""
    from arx.modules import telegram
    return bool(telegram.enabled(cfg) or (cfg.get("console") or {}).get("actions_from"))


def _accepted(name: str, fact: str) -> bool:
    from arx.modules import users
    acc = users.load_known().get("accounts")
    e = acc.get(name) if isinstance(acc, dict) else None
    return isinstance(e, dict) and fact in (e.get("signals_ok") or [])


def findings(cfg: dict | None = None, enforce: bool = False, now: float | None = None) -> list[dict]:
    """For the sweep, after the action log: the question about a visit, and with `hold` what happens without answer."""
    from arx.modules import actionlog
    cfg = config.load_config() if cfg is None else cfg
    how = mode(cfg)
    if how == "book":
        return []
    now = time.time() if now is None else now
    st = actionlog.load_state()
    waiting = st.get("unusual")
    holds = how == "hold" and enforce and not cfg.get("observe_only") and _answerable(cfg)
    out, moved = [], False
    for name, e in list(waiting.items()) if isinstance(waiting, dict) else ():
        fact = f"{FACT}~{e.get('fp')}"
        if not _FACT_RE.fullmatch(fact) or e.get("over"):
            continue
        if _accepted(name, fact):
            e["over"] = moved = True
        elif not e.get("said"):
            e["said"], moved = now, True
            out.append(_question(name, fact, str(e.get("what") or ""), holds))
        elif holds and now - float(e["said"]) >= HOLD_S:
            e["over"] = moved = True
            if (f := _hold(name, fact, cfg, now)) is not None:
                out.append(f)
    if moved:   # written now: a restart does not ask again, nor starts the wait again
        actionlog._save_state(st)
    return out


def _question(name: str, fact: str, what: str, holds: bool) -> dict:
    why = tr("it entered as always, but this is not what it does here: if it is that person, say it is legitimate; if "
             "not, contain the account")
    if holds:
        why += ". " + tr("If nobody answers in {n} minutes, its sessions are frozen until someone does",
                         n=int(HOLD_S // 60))
    return {"sev": "high" if holds else "med", "kind": "account_unusual", "why": why,
            "detail": tr("account {user} is doing today what it had never done: {list}", user=printable(name), list=what),
            "target": {"user": name, "signals": [fact]}, "fp_key": f"account_unusual|{name}|{fact}"}


def _hold(name: str, fact: str, cfg: dict, now: float) -> dict | None:
    """Freeze its sessions, with the brakes of a containment: never what could leave nobody who administers, and
    nothing at all if somebody already contained the account."""
    from arx.modules import contain
    if name in contain.load():
        return None
    pl = contain.plan(name, cfg, {"user": None, "loginuid": None, "ip": None, "loginuids": []}, now)
    if pl.get("refusal"):
        return None
    items, problems = contain.chosen(pl, ["freeze"])
    if problems or not items:
        return None
    got = contain.apply(pl, items, _by(fact), cfg, now)
    if not any(x.get("ok") for x in got.get("done") or []):
        return None
    return {"sev": "high", "kind": "account_unusual", "why": tr("saying it is legitimate thaws them; contain the "
                                                                "account if it is not that person"),
            "detail": tr("nobody answered about account {user}: its sessions are frozen, as they were", user=printable(name)),
            "target": {"user": name, "signals": [fact]}, "fp_key": f"account_unusual|{name}|{fact}|held"}


def _by(fact: str) -> str:
    return f"Arx ({fact})"


def accept(name: str, codes: list[str], by: str) -> list[str]:
    """A person said the visit is legitimate: it leaves the book, and what Arx froze for it goes back. A containment
    somebody else asked for stays. What to add to the answer."""
    from arx.modules import contain, riskbook
    said = []
    for m in filter(None, map(_FACT_RE.fullmatch, codes)):
        riskbook.forget(m.group(1), by)
        rec = contain.load().get(name)
        if not isinstance(rec, dict) or rec.get("by") != _by(m.group(0)):
            continue
        if rec.get("last_by") != rec.get("by"):
            said.append(tr("Its containment stays, because someone added to it: arx users contain {name} --undo",
                           name=printable(name)))
        elif all(ok for _i, ok, _m in contain.undo_all(name, by)):
            said.append(tr("Its sessions run again."))
        else:
            said.append(tr("⚠ Its sessions could not be thawed: arx users contain {name} --undo", name=printable(name)))
    return said
