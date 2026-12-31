"""`arx custody`: put a folder or a file in custody, work with it in a room, and take a file out with two signatures.
Everything is decided by the gate (custody.py); here it is asked for, and shown."""
from __future__ import annotations

import contextlib
import json
import os
import signal
import socket
import sys
import time

from arx import fdwait
from arx.i18n import N_, tr
from arx.modules import custody
from arx.modules.custody import MIB, error_text, hours, state_text, what_text
from arx.redact import printable

ADD_S = 300                   # a big folder is looked at whole
ROOM_S = 20                   # for the room to be ready to be entered
STEP_S = 2.0                  # between two looks at a request
# they keep snapshots or check the disk, and to do it they read the tables of the whole btrfs
TABLE_READERS = ("snapperd.service", "btrbk.service", "btrfs-scrub.service")
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system",
             "/lib/systemd/system")


def register(sub) -> None:
    p = sub.add_parser("custody", help=tr("folders and files that can be used and not taken out: custody"))
    s = p.add_subparsers(dest="custody_cmd", metavar="…")
    a = s.add_parser("add", help=tr("put a folder or a file in custody"))
    a.add_argument("path")
    a.add_argument("--roles", default="", help=tr("the roles that can work in it, comma-separated (by default, those with two people above them to sign)"))
    a.add_argument("--accounts", default="", help=tr("accounts that can also work in it, comma-separated"))
    w = s.add_parser("work", help=tr("open a room to work in it"))
    w.add_argument("path", nargs="?")
    r = s.add_parser("release", help=tr("ask for a file to be taken out (two other people sign it)"))
    r.add_argument("path")
    r.add_argument("--reason", required=True)
    r.add_argument("--no-wait", action="store_true", help=tr("do not wait here for the signatures"))
    for name, text in (("approve", N_("sign a request")), ("deny", N_("deny a request"))):
        s.add_parser(name, help=tr(text)).add_argument("id")
    d = s.add_parser("reader", help=tr("services that can read what is in custody (two signatures)"))
    ds = d.add_subparsers(dest="reader_cmd", required=True)
    for name, text in (("add", N_("let a service read it")), ("remove", N_("stop a service from reading it"))):
        x = ds.add_parser(name, help=tr(text))
        x.add_argument("unit")
        x.add_argument("path")
    s.add_parser("remove", help=tr("take it out of custody (two signatures)")).add_argument("path")
    b = s.add_parser("budget", help=tr("how much of it the terminals of a person may show (raising it: two signatures)"))
    b.add_argument("--hour", type=int, default=None, help=tr("MiB per hour"))
    b.add_argument("--day", type=int, default=None, help=tr("MiB per day"))
    t = s.add_parser("status", help=tr("what is in custody, and its rooms and requests"))
    t.add_argument("--json", action="store_true", help=tr("as JSON, for scripts"))
    s.add_parser("log", help=tr("what was done with it: rooms, requests, signatures and copies"))
    # what the units of the gate run (custodyroom)
    s.add_parser("__room").add_argument("id")
    s.add_parser("__ready").add_argument("unit")
    j = s.add_parser("__job")
    j.add_argument("mode")
    j.add_argument("id")


def _ask(req: dict, timeout: float = 5.0):
    from arx.modules import selfprotect
    return selfprotect.ask_gate(req, timeout=timeout, limit=1 << 20)


def _no(r: dict | None) -> int:
    print("⚠ " + error_text(r))
    return 1


def _pass(perm: str, act: str) -> dict | None:
    """The pass of the gate for that action, for the account that confirms it; None if it is not confirmed."""
    from arx import accounts
    if not accounts.governed():
        print(tr("Custody needs Arx accounts: create the first with  sudo arx account init <name>"))
        return None
    creds = accounts.authorize_creds(perm, act)
    return None if creds is None else dict(creds.gate or {})


def _split(v) -> list[str]:
    return [x.strip() for x in str(v or "").split(",") if x.strip()]


def run(args) -> int:
    cmd = getattr(args, "custody_cmd", None) or "status"
    if os.geteuid() != 0:
        print(tr("This needs root:  sudo arx custody …"))
        return 1
    if cmd == "__ready":
        from arx.modules import custodyready
        return custodyready.ready(args.unit)
    if cmd in ("__room", "__job"):
        from arx.modules import custodyroom
        return custodyroom.room(args.id) if cmd == "__room" else custodyroom.job(args.mode, args.id)
    return {"add": _add, "work": _work, "release": _release, "approve": _sign, "deny": _sign, "reader": _reader,
            "remove": _remove, "budget": _budget, "status": _status, "log": _log}[cmd](args)


# ── in and out of custody ────────────────────────────────────────────────────
def _add(args) -> int:
    path = os.path.abspath(args.path)
    asked = _split(args.roles)
    if odd := [x for x in asked if x not in custody.ROLES]:
        print(tr("There is no role {name}. The roles: {all}", name=printable(odd[0]), all=", ".join(custody.ROLES)))
        return 1
    roles, names = custody.who_list(asked, _split(args.accounts))
    if not asked and not names:
        roles = custody.able(_accounts())
        if len(roles) < len(custody.ROLES):
            print(tr("These roles will be able to work in it: {roles}. The others do not have two people above them to sign; "
                     "choose with --roles or --accounts.", roles=", ".join(roles)))
    print(tr("From now on {path} will only open inside a room of Arx (arx custody work), for root too. A service that reads "
             "it has to be declared after this (arx custody reader add SERVICE {path}), and until then it will not be able "
             "to. Taking a file out, or ending the custody, needs two other people to sign.", path=printable(path)))
    print(tr("Back up that disk with a tool that reads files by their path, not by their number as xfsdump does."))
    if units := table_readers(path):
        print(tr("On this btrfs, {units} can go on listing and deleting snapshots, or checking the disk, once declared as a "
                 "reader of every folder in custody on it. After this:", units=", ".join(units)))
        for unit in units:
            print(f"  sudo arx custody reader add {unit} {printable(path)}")
    gate = _pass("configure", custody.action("add", path, roles, names))
    if gate is None:
        return 1
    r = _ask({"op": "custody_add", "path": path, "roles": roles, "accounts": names, **gate}, ADD_S)
    if not (r or {}).get("ok"):
        return _no(r)
    print(tr("✓ {path} is in custody. To work in it:  sudo arx custody work {path}", path=printable(path)))
    if r.get("copies"):
        print(tr("  It is also in {n} btrfs snapshots, and there it is closed too: {where}", n=r.get("ncopies", 0),
                 where=", ".join(printable(str(x)) for x in r["copies"])))
    if r.get("wait"):
        print(tr("  Nothing can be signed yet: the accounts that sign need 72 hours without changes in their role, their "
                 "mark or their factors. The first two will be ready in {left}.", left=hours(r["wait"])))
    if (plain := unencrypted(path)) is not None:
        print("  " + plain)
    return 0


def _accounts() -> dict:
    """The accounts as they are written; none if they cannot be read (the gate decides with its own)."""
    from arx import accounts
    try:
        got = accounts.load().get("accounts")
    except (OSError, ValueError):      # the gate checks it all again: here it only chooses what to ask
        return {}
    return got if isinstance(got, dict) else {}


def unencrypted(path: str) -> str | None:
    """What to say if the disk below is not encrypted; None if it is, or if it cannot be known."""
    if _encrypted(path) is not False:
        return None
    return tr("The disk of {path} is not encrypted: whoever takes the disk, or starts the server from another one, reads what "
              "it holds. Encrypt it with LUKS.", path=printable(path))


def _btrfs_at(path: str) -> dict | None:
    """The mount of the btrfs that holds it; None if it is not one. It opens nothing: the path may be in custody."""
    from arx.modules import fusefence
    try:
        fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | os.O_CLOEXEC)
        try:
            at = fusefence.mount_of_fd(fd) or {}
        finally:
            os.close(fd)
    except OSError:
        return None
    return at if at.get("fstype") == "btrfs" else None


def table_readers(path: str, dirs: tuple = UNIT_DIRS) -> list[str]:
    """The services of this server that read the tables of a btrfs, if the path is on one."""
    if _btrfs_at(path) is None:
        return []
    return [u for u in TABLE_READERS if any(os.path.isfile(f"{d}/{u}") for d in dirs)]


def _btrfs_disks(path: str, sys_btrfs: str) -> list[str]:
    """The disks of the btrfs that holds it; none if it is not one."""
    at = _btrfs_at(path)
    if at is None:
        return []
    try:
        name = os.path.basename(os.path.realpath(at.get("source") or ""))
        for one in os.listdir(sys_btrfs):
            base = f"{sys_btrfs}/{one}/devices"
            if os.path.lexists(f"{base}/{name}") and name:
                return [os.path.realpath(f"{base}/{n}") for n in os.listdir(base)]
    except OSError:
        pass
    return []


def _encrypted(path: str, sys_dev: str = "/sys/dev/block", sys_btrfs: str = "/sys/fs/btrfs") -> bool | None:
    try:
        dev = os.stat(path).st_dev
    except OSError:
        return None
    todo = [os.path.realpath(f"{sys_dev}/{os.major(dev)}:{os.minor(dev)}")]
    if not os.path.isdir(todo[0]):
        todo = _btrfs_disks(path, sys_btrfs)   # a btrfs has several, and a number of its own
    if not todo:
        return None                            # it is not on a disk (tmpfs)
    seen: set = set()
    plain = False
    while todo and len(seen) < 64:
        at = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        with contextlib.suppress(OSError), open(at + "/dm/uuid", encoding="ascii", errors="replace", newline="\n") as f:
            if f.read(6) == "CRYPT-":
                continue
        below = []
        with contextlib.suppress(OSError):
            below = [os.path.realpath(f"{at}/slaves/{n}") for n in os.listdir(at + "/slaves")]
        todo += below
        plain = plain or not below
    return not plain


def _asked(r: dict | None) -> int:
    if not (r or {}).get("ok"):
        return _no(r)
    print(tr("✓ request {id}. Two other people sign it within 30 minutes, each in their own session:  sudo arx custody "
             "approve {id}. Then the gate does it at once.", id=r["id"]))
    return 0


def _remove(args) -> int:
    path = os.path.abspath(args.path)
    gate = _pass("configure", custody.action("remove", path))
    return 1 if gate is None else _asked(_ask({"op": "custody_remove", "path": path, **gate}))


def _reader(args) -> int:
    path, on = os.path.abspath(args.path), args.reader_cmd == "add"
    unit = args.unit if args.unit.endswith(".service") else args.unit + ".service"
    gate = _pass("configure", custody.action("reader", unit, path, on))
    return 1 if gate is None else _asked(_ask({"op": "custody_reader", "unit": unit, "path": path, "on": on, **gate}))


def _budget(args) -> int:
    hour, day = (None if x is None else x * MIB for x in (args.hour, args.day))
    if hour is None and day is None:
        r = _ask({"op": "custody_list"})
        if not (r or {}).get("ok"):
            return _no(r)
        print(_limits(r["limits"]))
        return 0
    gate = _pass("configure", custody.action("budget", hour, day))
    if gate is None:
        return 1
    r = _ask({"op": "custody_budget", "hour": hour, "day": day, **gate})
    if (r or {}).get("ok") and r.get("limits"):
        print("✓ " + _limits(r["limits"]))
        return 0
    return _asked(r)


def _limits(x: dict) -> str:
    return tr("The terminals of a person may show {hour} MiB per hour and {day} MiB per day.", hour=x["hour"] // MIB,
              day=x["day"] // MIB)


# ── a file out ───────────────────────────────────────────────────────────────
def _release(args) -> int:
    path = os.path.abspath(args.path)
    reason = printable(str(args.reason)).strip()
    if not custody.REASON_MIN <= len(reason) <= custody.REASON_MAX:     # the gate checks it too: here, before the key
        return _no({"why": "reason"})
    gate = _pass("window", custody.action("release", path, reason))
    if gate is None:
        return 1
    r = _ask({"op": "custody_ask", "path": path, "reason": reason, **gate})
    if not (r or {}).get("ok"):
        return _no(r)
    rid = r["id"]
    print(tr("✓ request {id}. It needs two signatures within 30 minutes:  sudo arx custody approve {id}", id=rid))
    if args.no_wait:
        print(tr("  How it goes:  sudo arx custody status"))
        return 0
    print(tr("  Waiting here (Ctrl-C leaves it waiting; it is also in  sudo arx custody status)."))
    try:
        return _wait(rid)
    except KeyboardInterrupt:
        print()
        return 0


def _wait(rid: str) -> int:
    said: tuple = ()
    silent = 0
    while True:
        r = _ask({"op": "custody_req", "id": rid})
        if r is None and silent < 30:          # the gate is being restarted
            silent += 1
            time.sleep(STEP_S)
            continue
        if not (r or {}).get("ok"):
            return _no(r)
        silent, q = 0, r["req"]
        now = (q["state"], len(q["signs"]))
        if now != said:
            said = now
            print("  " + _where(q))
        if q["state"] == "done":
            return 0
        if q["state"] in ("denied", "expired", "failed"):
            return 1
        time.sleep(STEP_S)


def _where(q: dict) -> str:
    """How a request goes, in one line."""
    state = q["state"]
    if state == "waiting":
        return tr("signatures: {n} of 2 ({left} left)", n=len(q["signs"]), left=hours(q["left"])) + (
            " · " + ", ".join(printable(n) for n in q["signs"]) if q["signs"] else "")
    if state == "done" and q.get("out") and q["left"] > 0:
        return tr("the copy is in {path}, only for your user, for {left}. Take it from outside the room:  cp {path} .",
                  path=printable(q["out"]), left=hours(q["left"]))
    if state == "denied":
        return tr("denied by {name}", name=printable(str(q.get("why"))))
    if state == "failed":
        return tr("it was not done: {why}", why=custody.fail_text(q.get("why")))
    if state == "approved" and q["left"] > 0 and q["kind"] in custody.WINDOWED:
        return tr("signed: whoever asked repeats the command now ({left} left)", left=hours(q["left"]))
    return state_text(state)


def _sign(args) -> int:
    yes = args.custody_cmd == "approve"
    rid = str(args.id).strip().lower()
    r = _ask({"op": "custody_req", "id": rid})
    if not (r or {}).get("ok"):
        return _no(r)
    q = r["req"]
    for line in _whole(q):
        print(line)
    if q["state"] == "hashing" and yes:
        print("⚠ " + tr("The fingerprint of the file is still being calculated: repeat this in a moment."))
        return 1
    if q["state"] != "waiting" and yes:
        return _no({"why": "state", "state": q["state"]})
    gate = _pass("accounts", custody.sign_action(rid, q["sha"], yes))
    if gate is None:
        return 1
    r = _ask({"op": "custody_sign", "id": rid, "yes": yes, "sha": q["sha"], **gate}, 60)
    if r is None and (now := (_ask({"op": "custody_req", "id": rid}) or {}).get("req")):
        print("⚠ " + tr("The gate is taking long to answer. This is how the request is now:"))
        for line in _whole(now):
            print(line)
        if now["state"] == "done":
            _starts()
        return 0 if now["state"] in (("approved", "copying", "done") if yes else ("denied",)) else 1
    if not (r or {}).get("ok"):
        return _no(r)
    if not yes:
        print(tr("✓ request {id} denied", id=rid))
    elif r["state"] == "waiting":
        print(tr("✓ signed. Another person is still needed."))
    elif r["state"] == "failed":
        print("⚠ " + tr("signed, and it could not be done: {why}", why=custody.fail_text(r.get("detail"))))
        return 1
    else:
        print(tr("✓ signed by two people: {state}", state=state_text(r["state"])))
        if r["state"] == "done":
            _starts()
    return 0


def _starts() -> None:
    """The services that read now what is in custody are ready to read from their start. With a gate that signs, only the
    guardian notes the pieces of Arx: it does it in its next round."""
    from arx import stateseal
    from arx.modules import custodyready
    if stateseal.governs():
        if custodyready.pending():
            print(tr("The guardian adjusts the start of that service in its next round, within a couple of minutes: wait "
                     "for it before restarting the service."))
        return
    for why in custodyready.keep():
        print("⚠ " + tr("a service may not be able to read from its start yet: {why}", why=why))


def _whole(q: dict) -> list[str]:
    """Everything whoever signs has to see."""
    d = q.get("detail") or {}
    out = [tr("Request {id} of {who}: {what}", id=q["id"], who=printable(str(q["by"])), what=what_text(q["kind"], d))]
    if q["kind"] == "release":
        if d.get("sha256"):
            out += [tr("  size:    {n} bytes", n=d.get("size")), f"  sha256:  {printable(str(d.get('sha256')))}"]
        out.append(tr("  reason:  {reason}", reason=printable(str(d.get("reason")))))
    out.append("  " + _where(q))
    return out


# ── what there is ────────────────────────────────────────────────────────────
def _status(args) -> int:
    r = _ask({"op": "custody_list"})
    if not (r or {}).get("ok"):
        return _no(r)
    if getattr(args, "json", False):
        print(json.dumps({k: v for k, v in r.items() if k != "ok"}, ensure_ascii=False, indent=1))
        return 0
    for line in status_lines(r):
        print(line)
    return 0 if not r["roots"] or r.get("armed") else 1


def _when(t) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(float(t or 0)))


def status_lines(r: dict) -> list[str]:
    roots = {x["id"]: x for x in r["roots"]}
    left = ["⚠ " + custody.left_text()] if r.get("orphaned") else []
    if not roots:
        return [tr("Nothing is in custody. To put a folder in:  sudo arx custody add FOLDER"), *left]
    if r.get("armed"):
        out = [tr("✓ in custody and closed:") if r.get("trusted") else
               tr("✓ in custody and closed; the gate is still checking its record, and signs and opens nothing until then:")]
    else:
        out = [tr("⚠ in custody, and NOT closed yet since this start: {why}", why=printable(str(r.get("why_not") or "?")))]
    for x in roots.values():
        who = ", ".join([*(x.get("roles") or []), *(x.get("accounts") or [])])
        out.append(tr("  {path}  · works in it: {who} · by {by}, {when} UTC", path=printable(x["path"]), who=printable(who),
                      by=printable(str(x.get("by"))), when=_when(x.get("wall"))))
        if x.get("absent"):
            out.append("    ⚠ " + tr("not in its place: {why}", why=printable(str(x["absent"]))))
        if x.get("note"):
            out.append("    ⚠ " + printable(str(x["note"])))
        if x.get("lacking"):
            out.append("    ⚠ " + custody.lacking_text(x["lacking"]))
    out += left
    if r.get("readers"):
        out.append(tr("Services that read it:"))
        for x in r["readers"]:
            state = tr("changed since it was signed: it does not read") if x.get("changed") else \
                tr("running") if x.get("running") else tr("stopped")
            out.append(f"  {printable(x['unit'])}  → {printable((roots.get(x['root']) or {}).get('path') or '?')}  · {state}")
    if r.get("rooms"):
        out.append(tr("Rooms open:"))
        for x in r["rooms"]:
            out.append(tr("  {id}  {account} in {path}, since {when} UTC · {seen} KiB shown · {n} files", id=x["id"],
                          account=printable(x["account"]), path=printable((roots.get(x["root"]) or {}).get("path") or "?"),
                          when=_when(x["wall"]), seen=int(x.get("seen") or 0) // 1024, n=len(x.get("files") or [])))
    live = [q for q in r.get("reqs") or [] if q["state"] in ("hashing", "waiting", "approved", "copying") or q["left"] > 0]
    if live:
        out.append(tr("Requests:"))
        for q in live:
            out += ["  " + ln for ln in _whole(q)]
    if r.get("signers"):
        out.append(tr("Who can sign:"))
        for x in r["signers"]:
            mark = f"{x['role']}, {tr('custodian')}" if x.get("custodian") else str(x["role"])
            out.append(f"  {printable(x['name'])}  ({mark})" + (
                "  · " + tr("in {left}", left=hours(x["wait"])) if x.get("wait") else ""))
    out.append(_limits(r["limits"]))
    out += [tr("  {who}: {hour} KiB this hour, {day} KiB today", who=printable(n), hour=s[0] // 1024, day=s[1] // 1024)
            for n, s in sorted((r.get("spent") or {}).items()) if s[1]]
    out.append(tr("Arx does not read or copy what is in custody either: no backups, vault copies or file scans of it."))
    return out


def _log(args) -> int:
    r = _ask({"op": "custody_list", "log": True})
    if not (r or {}).get("ok"):
        return _no(r)
    rows = r.get("log") or []
    if not rows:
        print(tr("Nothing yet."))
    for e in rows:
        for f in custody.event_findings({**e, "action": "custody_" + str(e.get("what"))}):
            print(f"{_when(e.get('at'))}  {f['detail']}")
    return 0


# ── a room, from the terminal ────────────────────────────────────────────────
def _which(path: str | None, roots: list[dict]) -> str | None:
    """The folder in custody a person means: the one that holds that path; without it, the one where they are, or the
    only one."""
    try:
        at = os.path.abspath(path) if path else os.getcwd()
    except OSError:                             # the folder they were in is no longer there
        at = ""
    for x in roots:
        if at == x["path"] or at.startswith(x["path"].rstrip("/") + "/"):
            return x["path"]
    return at if path else roots[0]["path"] if len(roots) == 1 else None


def _work(args) -> int:
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(tr("A room needs a terminal."))
        return 1
    r = _ask({"op": "custody_list"})
    if not (r or {}).get("ok"):
        return _no(r)
    path = _which(args.path, r["roots"])
    if path is None and r["roots"]:
        print(tr("Say which one:"))
        for x in r["roots"]:
            print("  sudo arx custody work " + printable(x["path"]))
        return 1
    if path is None:
        print(status_lines(r)[0])
        return 1
    try:
        gate = _pass("window", custody.action("work", path))
        if gate is None:
            return 1
        r = _ask({"op": "custody_open", "path": path, **gate}, 30)
        if not (r or {}).get("ok"):
            return _no(r)
        s = _enter(r["sock"])
    except KeyboardInterrupt:                   # nobody goes in, and the gate closes the room on its own
        print()
        return 130
    if s is None:
        print("⚠ " + tr("the room did not open (journalctl -u arx-custody-{id})", id=r["id"]))
        return 1
    return attach(s, sys.stdin.fileno(), sys.stdout.fileno())


def _enter(path: str, timeout: float = ROOM_S) -> socket.socket | None:
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(path)
            return s
        except OSError:
            s.close()
            time.sleep(0.1)
    return None


NOTICES = {
    "warn": N_("80 % of what your terminals may show for now has been shown"),
    "alone": N_("the gate is not there now: this room waits for it for a minute"),
    "back": N_("the gate is back"),
}
ENDS = {
    "removed": N_("the room was closed: this is no longer in custody"), "gate": N_("the room was closed: the gate did not come back"),
    "stopped": N_("the room was stopped"),
}


def notice_text(d: dict) -> str | None:
    code = str(d.get("code"))
    if code == "open":
        lim = d.get("limits") or {}
        return tr("room {id}: what you write stays here, /tmp goes when you close it (exit), and there is no network. It may "
                  "show {hour} MiB per hour.", id=printable(str(d.get("id"))), hour=int(lim.get("hour") or 0) // MIB)
    if code == "full":
        left = d.get("left")
        return tr("your terminals have shown all they may for now: this one goes on in {left}. What you type still arrives",
                  left=hours(left if type(left) in (int, float) else 0))
    return tr(NOTICES[code]) if code in NOTICES else None


def attach(s: socket.socket, stdin: int, stdout: int) -> int:
    """This terminal, joined to the one of the room until it ends. The code of its shell."""
    import termios
    import tty

    from arx.modules.custodyroom import Wire
    wire = Wire(s)
    wake, waker = os.pipe()
    os.set_blocking(waker, False)

    def size() -> list | None:
        with contextlib.suppress(OSError):
            got = os.get_terminal_size(stdout)
            return [got.lines, got.columns]
        return None

    def on(_sig, _frame):
        with contextlib.suppress(OSError):
            os.write(waker, b"w")

    def say(text: str | None) -> None:
        if text:
            _write(stdout, ("\r\n— arx: " + text + "\r\n").encode("utf-8", "replace"))
    wire.put(b"H", json.dumps({"term": os.environ.get("TERM"), "lang": os.environ.get("LANG"), "size": size()}).encode())
    was_on = signal.signal(signal.SIGWINCH, on)
    was = termios.tcgetattr(stdin)
    end, entered, typing = None, False, True
    try:
        while end is None and not wire.gone:
            reads = [wire, wake] + ([stdin] if entered and typing and len(wire.out) < 1 << 16 else [])
            r, w = fdwait.wait(reads, [wire] if wire.out else (), 5)
            if wake in r:
                os.read(wake, 512)
                if entered:
                    wire.put(b"W", json.dumps(size()).encode())
            if w:
                wire.flush()
            if stdin in r:
                data = b""
                with contextlib.suppress(OSError):
                    data = os.read(stdin, 4096)
                if not data:                    # the terminal is gone
                    break
                wire.put(b"D", data)
            for kind, data in wire.frames() if wire in r else []:
                if kind == b"D":
                    _write(stdout, data)
                    continue
                try:
                    d = json.loads(data)
                except (ValueError, RecursionError):
                    d = None
                if not isinstance(d, dict):
                    continue
                if kind == b"E":
                    end = d
                elif kind == b"N":
                    say(notice_text(d))
                    if d.get("code") == "open" and not entered:
                        entered = True
                        tty.setraw(stdin, termios.TCSADRAIN)
                        wire.put(b"W", json.dumps(size()).encode())
    except OSError:                             # the terminal is gone
        pass
    finally:
        with contextlib.suppress(OSError, termios.error):
            termios.tcsetattr(stdin, termios.TCSADRAIN, was)
        signal.signal(signal.SIGWINCH, was_on if was_on is not None else signal.SIG_DFL)
        wire.close()
        os.close(wake)
        os.close(waker)
    if end is None:
        print(tr("The room was closed."))
        return 1
    why = str(end.get("why"))
    if why in ("start", "kernel"):
        print(tr("the room did not open: {detail}", detail=printable(str(end.get("detail") or "?"))))
        return 1
    if why in ENDS:
        print(tr(ENDS[why]))
        return 1
    print(tr("Room closed."))
    code = end.get("code")
    return code if type(code) is int and 0 <= code < 256 else 128 - code if type(code) is int and -128 < code < 0 else 0


def _write(fd: int, data: bytes) -> None:
    while data:
        try:
            data = data[os.write(fd, data):]
        except (BlockingIOError, InterruptedError):
            fdwait.wait((), [fd], 1)
