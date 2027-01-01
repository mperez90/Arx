"""The slow story (0.1.3): what each account, service and network did in the last 90 days, in steps.

The chain of `intrusion` looks at 24 hours. Someone who takes one step a week leaves, each time, a single signal that
expires before the next one. Here every signal the rules attributed leaves one line: when, of which class, how serious
and the fingerprint of its finding. No text of anybody. When steps of different classes, on different days and at least
one of them serious, belong to the same subject, they tell one story, and it is said.

- Subjects: `user:<account>`, `unit:<service>` and `net:<network>`. What an account CAN do is its level (users.py); this
  is what it DID, and its story is said there, as one more signal of the account.
- Classes count whole for 90 days: the weight that halves every 14 days only orders and prunes. The same class again
  does not raise anything. What the AI hunter says is not a step.
- A network never tells a story by itself (an office, a provider): it only adds to an account that already has steps from
  it, and when something ties both (the same address, that very account tried, or the same class on the same day).
- What a person accepted, unlocked or called legitimate does not count, and what is accepted later is taken out. What Arx
  contained counts: it was real.
- It never contains anything: it is said, and a person (or an unambiguous signal) decides.

The file is sealed with its own key, and each step is also a line of the chained incident log with the number of the book.
If the seal does not match, or the book is behind what the log says, it is said and the book is made again from the log.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import threading
import time
from datetime import datetime, timezone

from arx import config, obstime
from arx.i18n import tr
from arx.modules import logchain, vitals

KEEP_S = 90 * 86400
HALF_S = 14 * 86400
APART_S = 86400              # a story in less than this is the 24-hour chain's
SUBJECTS_MAX = {"user": 128, "unit": 128, "net": 256}
STEPS_MAX = 24               # per subject
CLASS_MAX = 4                # per subject and class: the first, the last and the most serious ones
DAY_MAX = 2                  # per subject, class and day; the rest only count
FORGOT_MAX = 512
REFS_MAX = 4                 # addresses (as a digest) a step of a network remembers
SOFT_SAVE_S = 600.0          # what only changed in networks waits this much to be written
JUMP_S = 30 * 86400          # a date this far from the last one seen is not believed until it holds
HOLD_S = 86400               # ... for this long, in time the server was seen running
AGAIN_S = 86400              # what did not fit is not a new step again for this long
PRUNED_MAX = 4096
LINES_MAX = 500              # lines for the incident log that wait until the book is on the disk
NEED, NEED_POWER = 3, 2      # classes for a story; for an account of level 3 or 4
POWER_LEVEL = 3
SERIOUS = 3
VERSION = 1
CLASSES = frozenset({"access", "exec", "persist", "privesc", "evasion", "impact", "discovery", "cred", "c2", "canary"})
# what whoever administers a server does any week of the year: not the serious step of a story of theirs
ADMIN_OWN = frozenset({"access", "persist", "evasion", "discovery"})
SAME_SESSION_S = 3600        # an access whose session is not known: what comes this soon after it is of that session
NET_KINDS = {"port_scan": "discovery", "web_scan": "discovery", "auth_bruteforce": "cred"}
_SEV = {"info": 0, "low": 1, "med": 2, "high": 3, "crit": 4}
_SUBJECT_RE = re.compile(r"(?:user|unit|net):[^\s\x00-\x1f]{1,128}")
_FP_RE = re.compile(r"[0-9a-f]{4,40}")
_KIND_RE = re.compile(r"[a-z0-9_]{1,40}")

_lock = threading.RLock()
_MEM0 = {"path": None, "book": None, "sig": None, "dirty": False, "saved": 0.0, "checked": False}
_mem: dict = {**_MEM0, "lines": [], "pruned": {}}
_marks: dict = {"at": None, "mark": None}


def reset() -> None:
    with _lock:
        _mem.update(_MEM0, lines=[], pruned={})
        _marks.update(at=None, mark=None)


def _path():
    return config.state_dir() / "riskbook.json"


def _key_path():
    return config.state_dir() / "riskbook.key"


def _log_path():
    from arx.modules import response
    return response._incidents_path()


# ── the seal ─────────────────────────────────────────────────────────────────
def _read_key() -> bytes | None:
    try:
        fd = os.open(_key_path(), os.O_RDONLY | logchain.NOFOLLOW | logchain.CLOEXEC)
    except OSError:
        return None
    try:
        raw = os.read(fd, logchain.KEY_LEN + 1)
    finally:
        os.close(fd)
    return raw[12:] if len(raw) == logchain.KEY_LEN and raw[:4] == logchain.KEY_MAGIC else None


def _new_key() -> bytes:
    key = secrets.token_bytes(32)
    fd = os.open(_key_path(), os.O_RDWR | os.O_CREAT | logchain.NOFOLLOW | logchain.CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        logchain._nocow(fd)
        os.pwrite(fd, logchain.KEY_MAGIC + (0).to_bytes(8, "big") + key, 0)
        os.ftruncate(fd, logchain.KEY_LEN)
        os.fsync(fd)
    finally:
        os.close(fd)
    return key


def _mac(key: bytes, book: dict) -> str:
    return hmac.new(key, b"arx-riskbook-v1" + logchain.canonical({k: v for k, v in book.items() if k != "mac"}),
                    hashlib.sha256).hexdigest()


def _empty() -> dict:
    return {"v": VERSION, "seq": 0, "subjects": {}, "forgot": {}, "remade": []}


def _sound(d) -> bool:
    """The shape of a book (what the seal covers was written by this module; this is for one of another version)."""
    return isinstance(d, dict) and d.get("v") == VERSION and type(d.get("seq")) is int and \
        all(isinstance(d.get(k), dict) for k in ("subjects", "forgot")) and isinstance(d.get("remade"), list)


def _sig():
    try:
        st = os.stat(_path(), follow_symlinks=False)
    except OSError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


def _last_logged() -> tuple[int, bool]:
    """(the highest number of the book in the incident log, whether the log has any step)."""
    top, some = 0, False
    for kind in ("risk_step", "risk_forgot"):
        try:
            rec = logchain.last_record(_log_path(), kind, max_bytes=16 << 20)
        except Exception as e:  # noqa: BLE001 - without the log there is nothing to compare with
            vitals.swallowed("riskbook._last_logged", e)
            rec = None
        if rec and type(rec.get("book")) is int:
            top, some = max(top, rec["book"]), True
    return top, some


def _load(now: float, check: bool = True) -> dict:
    """The book, checked: its seal and, the first time in each process that keeps it (`check`), its number against the
    incident log's."""
    if _mem["path"] != str(_path()):
        _mem.update(_MEM0, path=str(_path()), lines=[], pruned={})
    sig = _sig()
    check = check and not _mem["checked"]
    if _mem["book"] is not None and sig == _mem["sig"] and not check:
        return _mem["book"]
    before = _mem["book"]
    d = config.read_json(_path(), None) if sig else None
    why = None
    if d is None:
        if before is not None and _mem["sig"] is not None or check and _last_logged()[1]:
            why = "missing"
    else:
        key = _read_key()
        if key is None or not _sound(d) or not hmac.compare_digest(str(d.get("mac") or ""), _mac(key, d)):
            why = "seal"
        elif before is not None and d["seq"] < before["seq"] and not _mem["dirty"]:
            why = "older"
        elif check and _last_logged()[0] > d["seq"]:
            why = "older"
    if why:
        d = _again(now, before)
        d["remade"] = [*d["remade"], [why, int(now)]][-4:]   # the guardian says it, whoever found it
        _mem["dirty"] = True
        _mem["saved"] = 0.0
    if d is None:
        d = before if before is not None else _empty()   # nothing was ever kept (or not yet: no room)
    elif d is not before:   # what this process added and is not on the disk yet goes on top
        for line, _text in _mem["lines"]:
            d["seq"] += 1
            line["book"] = d["seq"]
            _replay(d, line, now)
            _mem["dirty"] = True
    _mem.update(book=d, sig=sig, checked=_mem["checked"] or check)
    return _mem["book"]


def _tamper(why: str, n: int, now: float) -> dict:
    what = {"missing": tr("the 90-day record of steps is gone"),
            "seal": tr("the 90-day record of steps does not carry the seal of Arx"),
            "older": tr("the 90-day record of steps is older than what the incident log says")}[why]
    return {"sev": "high", "kind": "risk_book_tamper",
            "detail": tr("{what}: Arx made it again from the chained incident log ({n} subjects)", what=what, n=n),
            "why": tr("someone who comes back little by little gains if the server forgets the earlier steps: look at who "
                      "was root when it changed"),
            "target": {"file": "riskbook.json"}, "fp_key": f"risk_book_tamper|{why}|{int(now // 3600)}"}


def _again(now: float, before: dict | None) -> dict:
    """The book, from the lines of the chained incident log (and what this process still remembers of the networks)."""
    d = _empty()
    try:
        recs = logchain.records(_log_path(), ("risk_step", "risk_forgot", "incident"))
    except Exception as e:  # noqa: BLE001 - what the log cannot give is not invented
        vitals.swallowed("riskbook._again", e)
        recs = []
    recs = [(r, at) for r in recs if (at := _epoch(r.get("at"))) is not None]
    if before is not None and "at" in before:
        d.update({k: before[k] for k in ("at", "jump") if k in before})
    elif (past := [at for _r, at in recs if at <= now]) and now - max(past) > JUMP_S:
        # nothing says which date is good: the last one of the log, until this one holds
        d.update(at=int(max(past)), jump={"since": obstime.mark(), "said": True})
    clock = _clock(d, now)
    for r, at in recs:
        if clock - at > KEEP_S:
            continue
        if r["kind"] in ("risk_step", "risk_forgot"):
            d["seq"] = max(d["seq"], r["book"] if type(r.get("book")) is int else 0)
            _replay(d, r, at)
        elif r.get("finding_kind") in NET_KINDS:
            _put_net(d, {"kind": r["finding_kind"], "sev": r.get("sev"), "target": r.get("target")}, int(at),
                     str(r.get("fp") or ""), frozenset())
    if before is not None:
        d["seq"] = max(d["seq"], before["seq"])
        d["remade"] = list(before["remade"])
    _prune(d, clock)
    return d


def _replay(d: dict, r: dict, at: float) -> None:
    """What a line of the incident log says, into the book."""
    if r["kind"] == "risk_step":
        _put(d, str(r.get("subject") or ""), r.get("t") if type(r.get("t")) is int else int(at), str(r.get("cls") or ""),
             str(r.get("step") or ""), r.get("level"), str(r.get("fp") or ""), r.get("refs"))
    else:
        _take_out(d, r.get("subject"), [str(x) for x in r.get("fps") or []], int(at))


# ── the date ─────────────────────────────────────────────────────────────────
# `at` is the last date the book believed, to the day. A date far from it (the clock was moved, a machine without its own
# clock, a server that was off for months) orders nothing out until it has held for a day of time seen running.
def _clock(d: dict, now: float) -> float:
    """The date to measure ages with: this one or, while it has yet to hold, the earlier of it and the last believed, so
    that no step expires (nor is born expired) because of a date that is wrong."""
    return min(now, float(d["at"])) if _jumping(d, now) else now


def _jumping(d: dict, now: float) -> bool:
    at = d.get("at")
    return type(at) is int and abs(now - at) > JUMP_S


def _tick(d: dict, now: float) -> bool:
    """The date moves on in the book. True if that is something to keep."""
    if _jumping(d, now):
        jump = d.get("jump")
        since = jump.get("since") if isinstance(jump, dict) else None
        held = obstime.elapsed(since)
        if held is None or held < 0:   # it starts to hold now (or its mark is of another count)
            new = obstime.mark()
            if isinstance(jump, dict) and new is None:
                return False
            d["jump"] = {**(jump if isinstance(jump, dict) else {}), "since": new}
            return True
        if held < HOLD_S:
            return False
    elif "jump" not in d and type(d.get("at")) is int and abs(now - d["at"]) < 86400:
        return False
    d["at"] = int(now)
    d.pop("jump", None)
    for s in (s for steps in d["subjects"].values() for s in steps if s["l"] > now + 86400):   # taken with another date
        s.update(t=min(s["t"], int(now)), l=int(now))
    d["forgot"] = {k: min(t, int(now)) if type(t) is int else t for k, t in d["forgot"].items()}
    return True


def _jumped(d: dict, now: float) -> dict | None:
    """Said once: the date is far ahead of the last one, and the book waits before it forgets anything."""
    if not isinstance(d.get("jump"), dict) or d["jump"].get("said") or now < d["at"]:
        return None
    d["jump"]["said"] = True
    days = int((now - d["at"]) // 86400)
    return {"sev": "info", "kind": "risk_book_clock",
            "detail": tr("the date moved {n} days at once: the 90-day record keeps all its steps until the new date has held "
                         "for a day", n=days),
            "why": tr("a clock that jumps, or a server that was off, must not make the earlier steps expire: if the server "
                      "was running, look at who changed the date"),
            "target": {"days": days}, "fp_key": f"risk_book_clock|{d['at']}"}


def _save(now: float, soft: bool = False) -> None:
    d = _mem["book"]
    if soft and 0 <= now - _mem["saved"] < SOFT_SAVE_S:
        _mem["dirty"] = True
        return
    _mem["dirty"] = True   # until it is on the disk, whatever stops it
    key = _read_key() or _new_key()
    d["mac"] = _mac(key, d)
    kept = config.write_json(_path(), d, soft=True)
    _mem.update(sig=_sig() if kept else _mem["sig"], dirty=not kept, saved=now)


def _epoch(iso) -> float | None:
    try:
        t = datetime.fromisoformat(str(iso))
    except ValueError:
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()


def digest(what) -> str:
    return hashlib.sha256(str(what).encode("utf-8", "surrogatepass")).hexdigest()[:10]


def net_of(ip) -> str | None:
    """The network of an address (/24, or /48 in IPv6); None for this very server or what is not an address."""
    try:
        a = ipaddress.ip_address(str(ip).partition("%")[0])
    except ValueError:
        return None
    a = getattr(a, "ipv4_mapped", None) or a
    if a.is_loopback or a.is_unspecified:
        return None
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


# ── the steps ────────────────────────────────────────────────────────────────
# A step: {t: first time, l: last time, c: class, k: kind, s: severity 0-4, h: fingerprint, n: times, r: refs}
def weight(step: dict, now: float) -> float:
    return (1 + step["s"]) * 0.5 ** (max(0.0, now - step["l"]) / HALF_S)


def _refs(refs) -> list[str]:
    return [x for x in (refs if isinstance(refs, list) else []) if isinstance(x, str) and len(x) <= 48][:REFS_MAX]


def _put(d: dict, subject: str, t: int, cls: str, kind: str, sev, fp: str, refs=None) -> bool:
    """One step more of a subject. True if it changes what the book says (not just a count)."""
    if not (_SUBJECT_RE.fullmatch(subject) and cls in CLASSES and _KIND_RE.fullmatch(kind) and _FP_RE.fullmatch(fp)
            and type(sev) is int and 0 <= sev <= 4) or fp in d["forgot"]:
        return False
    steps = d["subjects"].setdefault(subject, [])
    refs = _refs(refs)
    for s in steps:
        if s["h"] == fp:
            stronger = sev > s["s"]
            kept = s["r"]
            if cls == "access" and abs(t - s["t"]) > SAME_SESSION_S:
                # an access is new once: its session is that of the first time, not that of every day it is used again
                if t < s["t"]:
                    kept = [r for r in kept if not r.startswith("s")]
                else:
                    refs = [r for r in refs if not r.startswith("s")]
            s.update(t=min(s["t"], t), l=max(s["l"], t), s=max(s["s"], sev), r=_refs(list(dict.fromkeys(kept + refs))))
            return stronger
    same = [s for s in steps if s["c"] == cls and s["t"] // 86400 == t // 86400]
    full = sum(s["c"] == cls for s in steps) >= CLASS_MAX
    if same and (full or len(same) >= DAY_MAX) and sev <= max(s["s"] for s in same):
        same[-1]["n"] += 1
        same[-1]["r"] = _refs(list(dict.fromkeys(same[-1]["r"] + refs)))
        return False
    one = {"t": t, "l": t, "c": cls, "k": kind, "s": sev, "h": fp, "n": 1, "r": refs}
    if full or len(steps) >= STEPS_MAX:   # with no room, only what takes the place of something lighter is new
        if not any(s is one for s in _keep_steps([*steps, one], max(t, *(s["l"] for s in steps)))):
            return False
    steps.append(one)
    return True


def _put_net(d: dict, f: dict, t: int, fp: str, usual) -> bool:
    target = f.get("target") if isinstance(f.get("target"), dict) else {}
    ip, cls = str(target.get("ip") or ""), NET_KINDS.get(str(f.get("kind")))
    net = net_of(ip)
    if not net or not cls or net in usual or target.get("client"):   # a client that works there, with an old password
        return False
    tried = str(target.get("user") or "").partition("@")[0].strip("?")
    return _put(d, f"net:{net}", t, cls, str(f["kind"]), min(2, _SEV.get(str(f.get("sev")), 0)), fp,
                [digest(ip), *([f"u{digest(tried)}"] if tried else [])])


def _keep_steps(steps: list[dict], now: float) -> list[dict]:
    """The steps that stay when there are too many: of each class the first and the most serious ones; the rest by
    weight. Many small steps never push out the serious one."""
    steps = sorted((s for s in steps if now - s["l"] <= KEEP_S), key=lambda s: (s["t"], s["h"]))
    out: list[dict] = []
    for cls in dict.fromkeys(s["c"] for s in steps):
        mine = [s for s in steps if s["c"] == cls]
        if len(mine) > CLASS_MAX:
            top = max(mine, key=lambda s: (s["s"], s["l"]))
            rest = sorted((s for s in mine if s is not mine[0] and s is not top), key=lambda s: -weight(s, now))
            mine = [mine[0], *([top] if top is not mine[0] else []), *rest]
            mine = mine[:CLASS_MAX]
        out += mine
    if len(out) > STEPS_MAX:   # one of each class first
        first = {id(max((s for s in out if s["c"] == c), key=lambda s: s["s"])) for c in {s["c"] for s in out}}
        out = sorted(out, key=lambda s: (id(s) not in first, -weight(s, now)))[:STEPS_MAX]
    return sorted(out, key=lambda s: (s["t"], s["h"]))


def _did_not_fit(subject: str, steps: list[dict], now: float) -> None:
    """Steps out for lack of room, not for their age: the same signal again (what is still there is seen at each sweep) is
    not a new step."""
    out = _mem["pruned"]
    for s in steps:
        if now - s["l"] <= KEEP_S:
            out[(subject, s["h"])] = (s["s"], now)
    while len(out) > PRUNED_MAX:
        out.pop(next(iter(out)))


def _known_out(subject: str, fp: str, sev: int, now: float) -> bool:
    was = _mem["pruned"].get((subject, fp))
    return was is not None and sev <= was[0] and abs(now - was[1]) < AGAIN_S


def _prune(d: dict, now: float) -> None:
    for subject in list(d["subjects"]):
        had = d["subjects"][subject]
        steps = _keep_steps(had, now)
        if len(steps) < len(had):
            kept = {s["h"] for s in steps}
            _did_not_fit(subject, [s for s in had if s["h"] not in kept], now)
        if steps:
            d["subjects"][subject] = steps
        else:
            d["subjects"].pop(subject)
    for typ, top in SUBJECTS_MAX.items():
        mine = [s for s in d["subjects"] if s.startswith(typ + ":")]
        if len(mine) > top:
            def rank(s):
                steps = d["subjects"][s]
                return len({x["c"] for x in steps}), sum(weight(x, now) for x in steps)
            for s in sorted(mine, key=rank)[:len(mine) - top]:
                _did_not_fit(s, d["subjects"].pop(s), now)
    live = [(k, t) for k, t in d["forgot"].items() if type(t) is int and now - t <= KEEP_S]
    d["forgot"] = dict(sorted(live, key=lambda x: x[1])[-FORGOT_MAX:])


def _take_out(d: dict, subject, fps: list[str], now: int) -> list[tuple[str, str]]:
    """Out of the book: those fingerprints of any subject, or everything a subject had. [(subject, fingerprint)]."""
    gone = []
    for s in list(d["subjects"]):
        if subject and s != subject:
            continue
        keep = []
        for step in d["subjects"][s]:
            if step["h"] in fps or subject and not fps:
                gone.append((s, step["h"]))
            else:
                keep.append(step)
        d["subjects"][s] = keep
        if not keep:
            d["subjects"].pop(s)
    for fp in {*fps, *(h for _s, h in gone)}:
        if _FP_RE.fullmatch(fp):
            d["forgot"][fp] = now
    return gone


def add(steps: list[dict], now: datetime | float | None = None, nets: list[tuple[dict, str]] = ()) -> int:
    """The steps [{subject, at, cls, kind, sev, fp, refs?}] and the findings of networks [(finding, fingerprint)] into
    the book. Each new step is also a line of the incident log. How many were new."""
    t = _now(now)
    if not steps and not nets:
        return 0
    news = 0
    with _lock, config.locked("riskbook", soft=True):
        d = _load(t)
        lines = _mem["lines"]
        for s in steps:
            at = min(int(t), int(_epoch(s.get("at")) or t))
            row = (str(s["subject"]), at, str(s["cls"]), str(s["kind"]), int(s.get("sev") or 0), str(s["fp"]), s.get("refs"))
            if not _known_out(row[0], row[5], row[4], t) and _put(d, *row):
                d["seq"] += 1
                news += 1
                lines.append(({"kind": "risk_step", "sev": "info", "book": d["seq"], "subject": row[0], "t": at,
                               "cls": row[2], "step": row[3], "level": row[4], "fp": row[5],
                               **({"refs": _refs(row[6])} if row[6] else {})}, ""))
        usual = _usual_nets() if nets else frozenset()
        soft = [_put_net(d, f, int(t), fp, usual) for f, fp in nets]
        if lines or any(soft) or _mem["dirty"]:
            _tick(d, t)
            _prune(d, _clock(d, t))
            _save(t, soft=not lines)
        out = _ready()
    _write_down(out)
    return news


def _ready() -> list[tuple[dict, str]]:
    """The lines that can go to the incident log: those of a book that is on the disk. If they went first and the book did
    not fit, after a restart it would seem older than its log."""
    out = _mem["lines"]
    if _mem["dirty"]:
        del out[:-LINES_MAX]
        return []
    _mem["lines"] = []
    return out


def _write_down(lines: list[tuple[dict, str]]) -> None:
    """The lines of the book in the incident log, each with its text (its own, or that of its step)."""
    from arx.modules import response
    for line, text in lines:
        try:
            response.record({**line, "detail": text or tr(
                "90-day record: {who}, a step of {what} ({step})", who=line["subject"],
                what=tr(CLASS_NAMES[line["cls"]]), step=line["step"])})
        except Exception as e:  # noqa: BLE001 - the step is in the sealed book; the log is its second copy
            vitals.swallowed("riskbook._write_down", e)


def _now(now) -> float:
    return now.timestamp() if isinstance(now, datetime) else time.time() if now is None else float(now)


def _usual_nets() -> frozenset:
    """The networks the accounts of this server already came from when the baseline was sealed."""
    from arx.modules import sensors
    return frozenset(n for x in sensors._baseline_logins() if (n := net_of(x.partition("@")[2])))


def forget(fp: str, by: str = "human", now: datetime | float | None = None) -> list[str]:
    """A person accepted that finding (or marked it as normal): it is not a step of anybody, now or later."""
    return _forget(None, [fp], by, now)


def forget_subject(subject: str, by: str = "human", now: datetime | float | None = None) -> list[str]:
    """A person unlocked the account, or said its story is legitimate: what it had until now does not count."""
    return _forget(subject, [], by, now)


def _forget(subject: str | None, fps: list[str], by: str, now) -> list[str]:
    t = _now(now)
    with _lock, config.locked("riskbook", soft=True):
        d = _load(t)
        new = {fp for fp in fps if _FP_RE.fullmatch(fp) and fp not in d["forgot"]}   # it will not count when it comes
        gone = _take_out(d, subject, fps, int(t))
        if gone or new:
            d["seq"] += 1
            _mem["lines"].append((
                {"kind": "risk_forgot", "sev": "info", "book": d["seq"], "by": by,
                 **({"subject": subject} if subject else {}), "fps": sorted(new | {h for _s, h in gone})},
                tr("90-day record: {who}, steps that no longer count: {n}", n=len(gone),
                   who=", ".join(sorted({s for s, _h in gone})[:5])) if gone else
                tr("90-day record: a finding that a person accepted will not count as a step")))
        if gone or fps:
            _tick(d, t)
            _prune(d, _clock(d, t))
            _save(t)
        out = _ready()
    _write_down(out)
    return sorted({s for s, _h in gone})


# ── the story ────────────────────────────────────────────────────────────────
def _tied_nets(d: dict, name: str, steps: list[dict]) -> list[dict]:
    """The steps of the networks this account came from, when something ties them to it."""
    out, me = [], f"u{digest(name)}"
    for net in {r for s in steps for r in s["r"] if "/" in r}:
        mine = [s for s in steps if net in s["r"]]
        ips = {r for s in mine for r in s["r"] if "/" not in r and not r.startswith("s")}
        days = {(s["c"], s["t"] // 86400) for s in mine}
        for x in d["subjects"].get(f"net:{net}") or []:
            if ips & set(x["r"]) or me in x["r"] or (x["c"], x["t"] // 86400) in days:
                out.append(x)
    return out


def session_ref(ses) -> str | None:
    """A login session of this boot, as a reference of a step; None if there is none."""
    from arx.modules import sensors
    ses = str(ses if ses is not None else "")
    return f"s{digest(f'{sensors._boot_id()}|{ses}')}" if ses.isdigit() and ses not in sensors._NO_LOGINUID else None


def _own_work(s: dict, steps: list[dict]) -> bool:
    """Of whoever administers the server: what is done any week of the year, and a change of the accounts or of the sudo
    rules, unless it was made in the very session of an access that was new."""
    if s["c"] in ADMIN_OWN:
        return True
    if s["c"] != "privesc" or s["k"] != "integrity":
        return False
    mine = {r for r in s["r"] if r.startswith("s")}
    for a in steps:
        if a["c"] == "access":
            its = {r for r in a["r"] if r.startswith("s")}
            if mine & its or not (mine and its) and any(0 <= s[x] - a["t"] <= SAME_SESSION_S for x in ("t", "l")):
                return False
    return True


def _judge(d: dict, subject: str, need: int, admin: bool, now: float) -> dict | None:
    clock = _clock(d, now)
    steps = [s for s in d["subjects"].get(subject) or [] if clock - s["l"] <= KEEP_S]
    if not steps:
        return None
    if not any(s["s"] >= SERIOUS and s["c"] != "access" and not (admin and _own_work(s, steps)) for s in steps):
        return None
    if subject.startswith("user:"):
        steps = steps + _tied_nets(d, subject[5:], steps)
    first: dict[str, int] = {}
    for s in steps:
        first[s["c"]] = min(first.get(s["c"], s["t"]), s["t"])
    if len(first) < need or max(first.values()) - min(first.values()) < APART_S:
        return None   # few classes, the same one again, or all in one day (the 24-hour chain has already judged that)
    return {"subject": subject, "classes": sorted(first), "since": min(first.values()), "last": max(s["l"] for s in steps),
            "steps": [{"t": s["t"], "cls": s["c"], "kind": s["k"], "sev": s["s"], "fp": s["h"]}
                      for s in sorted(steps, key=lambda s: s["t"])]}


def story_of(name: str, level: int | None, now: datetime | float | None = None) -> dict | None:
    """The slow story of an account, or None. `level`: its level (users.py), what it can do."""
    from arx.modules import intrusion
    t = _now(now)
    power = (level or 0) >= POWER_LEVEL
    with _lock:
        d = _peek(t)
        if f"user:{name}" not in d["subjects"]:
            return None
        return _judge(d, f"user:{name}", NEED_POWER if power else NEED,
                      power or intrusion.privilege(name) in ("admin", "root"), t)


def _peek(now: float) -> dict:
    """The book to read it. Whoever cannot open it (the CLI of an account without permission) sees none."""
    try:
        with config.locked("riskbook", soft=True):
            return _load(now, check=False)
    except Exception as e:  # noqa: BLE001
        vitals.swallowed("riskbook._peek", e)
        return _empty()


def mark(now: float | None = None) -> tuple:
    """What changes when an account may have another story to tell (users recalculates then): the accounts with steps of
    two or more classes, and which."""
    t = _now(now)
    with _lock:
        d = _peek(t)
        at = (d["seq"], len(d["forgot"]), int(t // 86400), _mem["sig"])
        if _marks["at"] != at:
            _marks.update(at=at, mark=tuple(sorted(
                (s, ",".join(sorted({x["c"] for x in d["subjects"][s]}))) for s in d["subjects"]
                if s.startswith("user:") and len({x["c"] for x in d["subjects"][s]}) >= NEED_POWER)))
        return _marks["mark"]


CLASS_NAMES = {"access": "initial access", "exec": "execution", "persist": "persistence",
               "privesc": "privilege escalation", "evasion": "defense impairment", "impact": "impact",
               "discovery": "discovery", "cred": "credential access", "c2": "command and control",
               "canary": "credential access"}


def told(story: dict) -> str:
    """The classes of a story in the order they happened, each with its day."""
    seen: dict[str, int] = {}
    for s in story["steps"]:
        seen.setdefault(tr(CLASS_NAMES[s["cls"]]), s["t"])
    return " → ".join(f"{name} ({time.strftime('%Y-%m-%d', time.gmtime(t))})" for name, t in seen.items())


def findings(now: datetime | float | None = None) -> list[dict]:
    """For the guardian's sweep: the book touched by someone else, and the slow story of a service (that of an account is
    said with the account), with a fingerprint for each set of classes."""
    t = _now(now)
    out: list[dict] = []
    with _lock, config.locked("riskbook", soft=True):
        d = _load(t)
        out += [_tamper(why, len(d["subjects"]), at) for why, at in d["remade"]]
        now_kept = bool(d["remade"]) | bool((d["subjects"] or d["forgot"]) and _tick(d, t)) | bool(_mem["lines"])
        d["remade"] = []
        if (moved := _jumped(d, t)) is not None:
            out.append(moved)
            now_kept = True
        for subject in [s for s in d["subjects"] if s.startswith("unit:")]:
            st = _judge(d, subject, NEED, False, t)
            if not st:
                continue
            key = f"{subject}|{','.join(st['classes'])}"
            unit = subject[5:]
            out.append({"sev": "high", "kind": "slow_story",
                        "detail": tr("service {unit}: separate steps that together tell one story: {list}", unit=unit,
                                     list=told(st)),
                        "why": tr("each step on its own said little; the same service taking them one by one is how "
                                  "someone who is inside moves slowly: look at what it runs and at its files"),
                        "target": {"unit": unit, "classes": st["classes"], "fps": [s["fp"] for s in st["steps"]][:STEPS_MAX]},
                        "set": "risk_story", "item": key, "fp_key": f"slow_story|{key}"})
        if now_kept or _mem["dirty"]:
            _save(t, soft=not now_kept)
        lines = _ready()
    _write_down(lines)
    return out


def accept_story(item: str, by: str = "human") -> bool:
    """A person says the steps of that service are its own work: they do not count (what it does next does)."""
    subject = str(item).partition("|")[0]
    return bool(_SUBJECT_RE.fullmatch(subject) and forget_subject(subject, by))
