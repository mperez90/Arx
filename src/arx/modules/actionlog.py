"""Arx · actionlog — what each account did on this server, and how sure Arx is (0.1.3, F2; internal design in
DevelopDocs/coord/0.1.3-diseno-informe-usuarios.md, §5, with the decisions of 2026-12-20).

Each action is one line of `actions.jsonl`, chained like the incident log: every line carries the hash of the one
before it and an HMAC with a key that moves forward every EPOCH_S and is overwritten in place (logchain's primitives),
so removing, reordering or editing a line breaks the chain from there, and whoever is root later does not have the key
of earlier lines. The head of the chain is anchored in the incident log every ANCHOR_EVERY_S (only its sequence number
and hash: the content never leaves the server unless the administrator exports it), and the incident log goes to the
witness. `arx users actions --verify` walks the files and the anchors.

A line says:
  who     the loginuid and audit session the kernel gave at login (inherited through sudo and su), the effective uid,
          the process and its start, and the Arx account whose change window was open in that session; or the service
          when it did not come from a login session;
  what    a package installed, upgraded or removed; a program no package installed, executed; a sensitive file written,
          created or removed (sudoers, cron, systemd units, authorized_keys, passwd, ld.so.preload, PAM, sshd…); a
          task, service or timer created, changed, enabled or removed; an SSH key added or removed; a port opened; an
          account created, removed or changed; a group membership; a password changed; a command run with sudo or a
          switch with su; a container started;
  object  path, device, inode, SHA-256 before and after, the package and its versions;
  when    wall clock and the clock since boot (with the boot id);
  how sure  «strong» only when the identity is the one the kernel stamped at that instant (an audit record, or the
          process read while it ran, pinned by a pidfd) and the object is the exact one (inode and SHA-256, or the
          package version of that run); «weak» otherwise (file owner, dates, closeness in time to a command), always
          said why. Weak lines are shown, never reverted on their own;
  undo    the inverse operation and the state before (small files are kept, by SHA-256, in actions-vault/).

Only actions with an effect on the system are recorded, never each command typed. Repeats within REPEAT_S are one line
with a counter. Retention: `actions.retention_days` (90 by default); every REMIND_EVERY_S Arx reminds the administrator
that what is older will be deleted, so it can be extended; when it is reached, nothing is deleted until the
administrator chooses to delete it, export it to a file or send it by mail (Arx asks for the address). A size cap
(`actions.max_mb`) protects the disk: past it, the oldest day goes, and that is recorded in the chain and the incident
log.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config
from arx.i18n import N_, tr
from arx.modules import logchain

FIELD = logchain.FIELD
LIVE = "actions.jsonl"
CHAIN = "actions-chain.json"
KEY = "actions.key"
STATE = "actions-state.json"
VAULT = "actions-vault"
SEG_RE = re.compile(r"^actions-(\d{8}T\d{6}Z)(?:-(\d+))?\.jsonl$")
LOCK = "actionlog"
EPOCH_S = 600
ANCHOR_EVERY_S = 900
ROTATE_BYTES = 16 << 20
RETENTION_DAYS = 90
RETENTION_MIN, RETENTION_MAX = 7, 3650
MAX_MB = 256
MAX_MB_MIN, MAX_MB_MAX = 16, 65536
REMIND_EVERY_S = 8 * 86400
REPEAT_S = 600.0
PER_SWEEP_MAX = 2000
PENDING_MAX = 5000
BLOB_MAX = 256 << 10
VAULT_MAX = 64 << 20
NEVER_COPY = ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-")
UNSET = 4294967295
MAIL_PART_BYTES = 10 << 20
REMOVED_KEEP = 500

STRONG, WEAK = "strong", "weak"
# why a line is strong or weak (shown translated)
REASONS = {
    "kernel_audit": N_("the kernel's audit record of the change names the login session"),
    "kernel_session": N_("the kernel's login identity of the process, read while it ran"),
    "kernel_service": N_("the kernel's record says a service did it, not a login session"),
    "inode": N_("tied to the exact file (device, inode and SHA-256)"),
    "package_run": N_("the package manager run of that session was the one running"),
    "package_record": N_("the package manager's own audit record names the session"),
    "names_object": N_("the command names this exact object"),
    "arx_window": N_("inside the change window of an Arx account"),
    "owner": N_("only the file owner"),
    "dates": N_("only the file dates"),
    "near_command": N_("close in time to a command of that account"),
    "requested_by": N_("only the package tool's own note"),
    "no_session": N_("no login session was running the package manager"),
    "unpinned": N_("the process could not be pinned while it was read"),
    "before_arx": N_("before Arx was installed"),
    "no_audit": N_("no audit record of who wrote it"),
    "arx_itself": N_("Arx did it, as its own response"),
}
LIFECYCLE = ("actions_chain_start", "actions_chain_cont", "actions_log_tamper", "actions_removed")


def settings(cfg: dict | None = None) -> dict:
    cfg = config.load_config() if cfg is None else cfg
    a = cfg.get("actions") if isinstance(cfg.get("actions"), dict) else {}

    def bounded(key, default, lo, hi):
        v = a.get(key, default)
        return min(hi, max(lo, int(v))) if isinstance(v, int) and not isinstance(v, bool) else default
    return {"enabled": a.get("enabled", True) is not False,
            "retention_days": bounded("retention_days", RETENTION_DAYS, RETENTION_MIN, RETENTION_MAX),
            "max_bytes": bounded("max_mb", MAX_MB, MAX_MB_MIN, MAX_MB_MAX) << 20}


# ── clocks and names ─────────────────────────────────────────────────────────
def boot_now() -> float:
    clock = getattr(time, "CLOCK_BOOTTIME", None)
    return time.clock_gettime(clock) if clock is not None else time.monotonic()


_BOOT_ID: list = [None]


def boot_id() -> str:
    if _BOOT_ID[0] is None:
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii", newline="\n") as f:
                _BOOT_ID[0] = f.read(64).strip()[:36] or "?"
        except OSError:
            _BOOT_ID[0] = "?"
    return _BOOT_ID[0]


def iso(t: float | None) -> str | None:
    if not isinstance(t, (int, float)):
        return None
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _day(t: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(t))


_names: dict = {}


def user_name(uid) -> str | None:
    if not isinstance(uid, int) or uid < 0 or uid >= UNSET:
        return None
    if uid not in _names:
        try:
            _names[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            _names[uid] = str(uid)
        if len(_names) > 4096:
            _names.clear()
    return _names[uid]


def when(t: float, boot: float | None = None, now: float | None = None) -> dict:
    """Wall clock and the clock since boot. For something read later (an audit record), the boot clock is derived:
    now on the boot clock minus how long ago it happened."""
    if boot is None:
        now = time.time() if now is None else now
        boot = boot_now() - max(0.0, now - t)
    return {"at": iso(t), "t": round(float(t), 3), "boot": round(float(boot), 3), "boot_id": boot_id()}


def who_session(loginuid, ses, euid=None, pid=None, start=None, exe=None, uid=None) -> dict:
    out = {"loginuid": loginuid, "user": user_name(loginuid), "ses": ses}
    for k, v in (("uid", uid), ("euid", euid), ("pid", pid), ("start", start), ("exe", exe)):
        if v is not None:
            out[k] = v
    return out


def who_service(uid, pid=None, exe=None, unit=None) -> dict:
    out = {"service": True, "uid": uid, "user": user_name(uid)}
    for k, v in (("pid", pid), ("exe", exe), ("unit", unit)):
        if v is not None:
            out[k] = v
    return out


def action(what: str, who: dict, obj: dict, t: float, certainty: str, why: list, undo: dict | None = None,
           src: str = "", boot: float | None = None, now: float | None = None, **extra) -> dict:
    return {"kind": "action", "what": what, "who": who, "object": obj, "when": when(t, boot, now),
            "certainty": certainty, "why": list(dict.fromkeys(why)), "undo": undo, "src": src, **extra}


# ── the chain ────────────────────────────────────────────────────────────────
def live_path() -> Path:
    return config.state_dir() / LIVE


def _chain_path() -> Path:
    return config.state_dir() / CHAIN


def _key_path() -> Path:
    return config.state_dir() / KEY


def _read_key() -> tuple[int, bytes] | None:
    try:
        fd = os.open(_key_path(), os.O_RDONLY | logchain.NOFOLLOW | logchain.CLOEXEC)
    except OSError:
        return None
    try:
        raw = os.read(fd, logchain.KEY_LEN + 1)
    finally:
        os.close(fd)
    if len(raw) != logchain.KEY_LEN or raw[:4] != logchain.KEY_MAGIC:
        return None
    return int.from_bytes(raw[4:12], "big"), raw[12:]


def _write_key(ep: int, key: bytes) -> None:
    fd = os.open(_key_path(), os.O_RDWR | os.O_CREAT | logchain.NOFOLLOW | logchain.CLOEXEC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        logchain._nocow(fd)
        os.pwrite(fd, logchain.KEY_MAGIC + ep.to_bytes(8, "big") + key, 0)
        os.ftruncate(fd, logchain.KEY_LEN)
        os.fsync(fd)
    finally:
        os.close(fd)


def load_chain() -> dict:
    st = config.read_json(_chain_path(), {})
    return st if isinstance(st, dict) else {}


def _seal(entry: dict, st: dict, k: tuple[int, bytes], extra: dict | None = None) -> bytes:
    ep, key = k
    chain = {"seq": int(st["seq"]) + 1, "ep": ep, "prev": st["head"], **(extra or {})}
    body = {**entry, FIELD: chain}
    chain["mac"] = logchain.mac_of(key, body)
    st["seq"], st["head"] = chain["seq"], logchain.head_of(body)
    return logchain._line_bytes(body)


def _evolve(st: dict, k: tuple[int, bytes], now: float) -> tuple[int, bytes]:
    """The key moves forward when lines are written and its epoch is over; the old one is overwritten in place."""
    if now - float(st.get("ep_at") or 0) < EPOCH_S and not (now < float(st.get("ep_at") or 0) - 600):
        return k
    ep, key = k
    new = (ep + 1, logchain.evolve2(key, ep))
    _write_key(*new)
    st["ep"], st["ep_at"] = new[0], now
    return new


def _genesis(now: float) -> tuple[dict, tuple[int, bytes]]:
    cid = secrets.token_hex(8)
    key = secrets.token_bytes(32)
    _write_key(0, key)
    st = {"id": cid, "seq": 0, "head": logchain.genesis_prev(cid), "ep": 0, "ep_at": now, "segs": [],
          "live": None, "removed": [], "anchored": {"seq": 0, "at": 0}}
    return st, (0, key)


def _problem(fd: int, fst: os.stat_result, st: dict) -> dict | None:
    """Is the live file what Arx left? (another file at its path, cut, lines added by someone, the end edited)"""
    size = fst.st_size
    expected = int(st.get("size") or 0)
    found = {"size": size, "expected": expected}
    if st.get("ino") is not None and (st.get("ino"), st.get("dev")) != (fst.st_ino, fst.st_dev):
        return {"what": "replaced", **found}
    if size < expected:
        return {"what": "cut", **found}
    if size > expected:
        return {"what": "added", **found}
    if size:
        last = logchain.parse(logchain._last_line(fd, size) or b"")
        if last is None or logchain.head_of(last) != st.get("head"):
            return {"what": "edited", **found}
    return None


TAMPER_TEXT = {"replaced": N_("the account action log was replaced or deleted (another file at its path)"),
               "cut": N_("the account action log was cut: it is shorter than Arx left it"),
               "added": N_("lines were added to the account action log by something other than Arx"),
               "edited": N_("the end of the account action log was edited"),
               "segment": N_("a closed day of the account action log was changed or removed outside Arx")}


def _seg_name(t0: float, taken: set) -> str:
    base = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(t0))
    name, n = f"actions-{base}.jsonl", 1
    while name in taken:
        n += 1
        name = f"actions-{base}-{n}.jsonl"
    return name


def _file_sha(path: Path) -> tuple[str, int] | None:
    h = hashlib.sha256()
    n = 0
    try:
        with open(path, "rb") as f:
            while True:
                b = f.read(1 << 20)
                if not b:
                    break
                h.update(b)
                n += len(b)
    except OSError:
        return None
    return h.hexdigest(), n


def _rotation_due(st: dict, size: int, now: float) -> bool:
    live = st.get("live") or {}
    if not size or not live:
        return False
    return size >= ROTATE_BYTES or _day(float(live.get("t0") or now)) != _day(now)


def _rotate(st: dict, now: float) -> dict | None:
    """The live file becomes a closed day (actions-<date>.jsonl) and the chain goes on in a new live file, whose first
    line names the closed one with its size and SHA-256."""
    live = st.get("live") or {}
    taken = {s["name"] for s in st.get("segs") or []}
    name = _seg_name(float(live.get("t0") or now), taken)
    src, dst = live_path(), config.state_dir() / name
    got = _file_sha(src)
    if got is None:
        return None
    os.rename(src, dst)
    seg = {"name": name, "first": live.get("first"), "last": st["seq"], "t0": live.get("t0"), "t1": live.get("t1"),
           "bytes": got[1], "sha256": got[0], "head": st["head"]}
    st.setdefault("segs", []).append(seg)
    st["live"], st["size"], st["ino"], st["dev"] = None, 0, None, None
    return {"name": name, "bytes": got[1], "sha256": got[0], "last": st["seq"]}


def append(entries: list[dict], now: float | None = None) -> list[dict]:
    """Seal and write `entries` (in one write, one fsync). Returns what was written (with its seal). What Arx finds
    wrong with the file first goes in as a sealed tamper line (and an incident, by the caller: `last_tamper`)."""
    now = time.time() if now is None else now
    entries = [{k: v for k, v in logchain.normalize(e).items() if k != FIELD} for e in entries if e]
    tampers: list[dict] = []
    written: list[dict] = []
    with config.locked(LOCK):
        st, k = load_chain(), _read_key()
        lines: list[bytes] = []
        if not st.get("id") or k is None:
            prior = st if st.get("id") else None
            st, k = _genesis(now)
            start = {"kind": "actions_chain_start", "when": when(now), "id": st["id"]}
            if prior is not None or live_path().exists():
                start["restarted"] = {"had_id": (prior or {}).get("id"), "had_seq": (prior or {}).get("seq")}
                tampers.append({"what": "restart", "had": start["restarted"]})
            if live_path().exists() and live_path().stat().st_size:
                os.rename(live_path(), config.state_dir() / _seg_name(now, set()).replace(".jsonl", ".orphan"))
            entries.insert(0, start)
        elif _rotation_due(st, int(st.get("size") or 0), now) and _matches_live(st):
            cont = _rotate(st, now)
            if cont is not None:
                entries.insert(0, {"kind": "actions_chain_cont", "when": when(now), "id": st["id"], "cont": cont})
        if not entries:
            return []
        fd = os.open(live_path(), os.O_RDWR | os.O_APPEND | os.O_CREAT | logchain.NOFOLLOW | logchain.CLOEXEC, 0o600)
        try:
            fst = os.fstat(fd)
            if st.get("seq"):
                bad = _problem(fd, fst, st)
                if bad is not None:
                    tampers.append(bad)
                    lines.append(b"\n" if fst.st_size and logchain._needs_nl(fd, fst.st_size) else b"")
            k = _evolve(st, k, now)
            pre_seq = st["seq"]
            for t in tampers:
                if t.get("what") != "restart":
                    lines.append(_seal({"kind": "actions_log_tamper", "when": when(now), **t}, st, k))
            for e in entries:
                lines.append(_seal(e, st, k))
            data = b"".join(lines)
            pre = fst.st_size
            logchain._write_all(fd, data)
            post = os.fstat(fd)
            live = st.get("live") or {"first": pre_seq + 1, "t0": now}
            live["t1"] = now
            st["live"] = live
            st.update(size=post.st_size, ino=post.st_ino, dev=post.st_dev)
            try:
                config.write_json(_chain_path(), st)
            except OSError:
                # the lines without the state that says where the file ends would look added by someone: undone, and
                # the caller keeps them for the next sweep (a full disk)
                try:
                    os.ftruncate(fd, pre)
                    os.fsync(fd)
                except OSError:
                    pass
                raise
        finally:
            os.close(fd)
        for raw in data.split(b"\n"):
            if raw:
                obj = logchain.parse(raw)
                if obj is not None:
                    written.append(obj)
    if tampers:
        _last_tamper[:] = tampers
    return written


_last_tamper: list = []


def take_tamper() -> list[dict]:
    out, _last_tamper[:] = list(_last_tamper), []
    return out


def _matches_live(st: dict) -> bool:
    try:
        s = os.lstat(live_path())
    except OSError:
        return False
    return (s.st_ino, s.st_dev, s.st_size) == (st.get("ino"), st.get("dev"), st.get("size"))


# ── reading ──────────────────────────────────────────────────────────────────
def files(st: dict | None = None) -> list[Path]:
    """The closed days (oldest first) and the live file."""
    st = load_chain() if st is None else st
    out = [config.state_dir() / s["name"] for s in st.get("segs") or [] if isinstance(s, dict) and s.get("name")]
    if live_path().exists():
        out.append(live_path())
    return out


def _lines(path: Path, needle: bytes | None = None):
    try:
        with open(path, "rb") as f:
            for raw in f:
                if needle is not None and needle not in raw:
                    continue
                obj = logchain.parse(raw.rstrip(b"\n"))
                if obj is not None:
                    yield obj
    except OSError:
        return


def read(account: str | None = None, since: float | None = None, what: tuple = ()) -> list[dict]:
    """The recorded actions, oldest first: of one account (what it did), from `since`, of some kinds."""
    needle = json.dumps(account, ensure_ascii=False).encode("utf-8", "backslashreplace") if account else None
    out = []
    for path in files():
        for obj in _lines(path, needle):
            if obj.get("kind") != "action":
                continue
            if account is not None and (obj.get("who") or {}).get("user") != account:
                continue
            t = (obj.get("when") or {}).get("t")
            if since is not None and isinstance(t, (int, float)) and t < since:
                continue
            if what and obj.get("what") not in what:
                continue
            out.append(obj)
    return out


def verify() -> dict:
    """Walk the closed days and the live file as one chain: each line's `prev` is the hash of the one before, the
    numbers follow, each new file names the one before it (its size and SHA-256), what was removed is in the chain,
    and each anchor in the incident log matches the line it names."""
    st = load_chain()
    problems: list[str] = []
    n = 0
    head = None
    seq = None
    removed = {r.get("name"): r for r in st.get("removed") or [] if isinstance(r, dict)}
    heads: dict[int, str] = {}
    first_file = True
    prev_sha = None
    for seg in [*(st.get("segs") or []), None]:
        path = config.state_dir() / seg["name"] if seg else live_path()
        if seg is None and not path.exists():
            break
        if seg is not None:
            got = _file_sha(path)
            if got is None:
                problems.append(tr("{name} is missing", name=seg["name"]))
                head, seq = seg.get("head"), seg.get("last")
                first_file, prev_sha = False, None
                continue
            if got[0] != seg.get("sha256"):
                problems.append(tr("{name} is not what Arx closed (its SHA-256 changed)", name=seg["name"]))
        file_first = True
        for obj in _lines(path):
            n += 1
            ch = obj.get(FIELD) or {}
            s = ch.get("seq")
            if not isinstance(s, int):
                problems.append(tr("a line without its seal in {name}", name=path.name))
                continue
            if obj.get("kind") == "actions_chain_cont" and first_file:
                cont = obj.get("cont") or {}
                if cont.get("name") not in removed:
                    problems.append(tr("the oldest kept file continues {name}, which Arx's retention never removed",
                                       name=str(cont.get("name"))))
                head, seq = ch.get("prev"), s - 1
            elif obj.get("kind") == "actions_chain_cont" and file_first and prev_sha is not None \
                    and (obj.get("cont") or {}).get("sha256") != prev_sha:
                problems.append(tr("{name} does not name the file before it as it is", name=path.name))
            if obj.get("kind") == "actions_chain_start":
                head, seq = logchain.genesis_prev(str(obj.get("id"))), s - 1
            if seq is not None and s != seq + 1:
                problems.append(tr("line {n} comes after {m}: lines are missing or out of order", n=s, m=seq))
            if head is not None and ch.get("prev") != head:
                problems.append(tr("line {n} does not follow the one before it (edited or removed)", n=s))
            head, seq = logchain.head_of(obj), s
            heads[s] = head
            first_file = file_first = False
        prev_sha = got[0] if seg is not None else None
    try:
        from arx.modules import response
        anchors = logchain.records(response._incidents_path(), ("actions_anchor",))
    except Exception:  # noqa: BLE001 - without the incident log, the chain alone
        anchors = []
    checked = 0
    for a in anchors:
        if a.get("chain") != st.get("id") or not isinstance(a.get("seq"), int):
            continue
        h = heads.get(a["seq"])
        if h is None:
            continue
        checked += 1
        if h != a.get("head"):
            problems.append(tr("line {n} is not the one anchored in the incident log on {at}", n=a["seq"],
                               at=str(a.get("at") or "?")))
    if st.get("seq") is not None and seq is not None and seq != st.get("seq"):
        problems.append(tr("the chain ends at line {n} but Arx wrote up to {m}", n=seq, m=st.get("seq")))
    return {"ok": not problems, "lines": n, "files": len(files(st)), "last": seq, "anchors": checked,
            "problems": problems[:50], "id": st.get("id")}


SEG_CHECK_S = 86400.0


def quick_check(now: float | None = None) -> list[dict]:
    """Before each anchor: the live file follows from its first line to the head Arx wrote (an edit in the middle
    keeps the size and the last line: only the chain shows it), and once a day the closed days keep their SHA-256.
    What is wrong goes in as a sealed tamper line (and an incident, by the caller)."""
    now = time.time() if now is None else now
    st = load_chain()
    if not st.get("id"):
        return []
    found: list[dict] = []
    head = None
    seq = None
    for obj in _lines(live_path()):
        ch = obj.get(FIELD) or {}
        s = ch.get("seq")
        if head is not None and (ch.get("prev") != head or s != (seq or 0) + 1):
            found.append({"what": "edited", "seq": s})
            break
        head, seq = logchain.head_of(obj), s
    else:
        if head is not None and head != st.get("head"):
            found.append({"what": "edited", "seq": seq})
    cst = load_state()
    if now - float(cst.get("seg_checked") or 0) >= SEG_CHECK_S:
        for seg in st.get("segs") or []:
            got = _file_sha(config.state_dir() / seg["name"])
            if got is None or got[0] != seg.get("sha256"):
                found.append({"what": "segment", "name": seg["name"], "missing": got is None})
        cst["seg_checked"] = now
    reported = set(cst.get("tamper_seen") or [])
    fresh = [f for f in found if json.dumps(f, sort_keys=True) not in reported]
    if fresh:
        cst["tamper_seen"] = sorted(reported | {json.dumps(f, sort_keys=True) for f in fresh})[-50:]
        append([{"kind": "actions_log_tamper", "when": when(now), **f} for f in fresh], now)
        _last_tamper.extend(fresh)
    _save_state(cst)
    return fresh


def anchor_tick(now: float | None = None) -> dict | None:
    """The head of the chain into the incident log (sequence and hash only), at most every ANCHOR_EVERY_S."""
    now = time.time() if now is None else now
    st = load_chain()
    a = st.get("anchored") or {}
    if not st.get("id") or int(st.get("seq") or 0) <= int(a.get("seq") or 0):
        return None
    if now - float(a.get("at") or 0) < ANCHOR_EVERY_S and now >= float(a.get("at") or 0):
        return None
    entry = {"kind": "actions_anchor", "sev": "info", "chain": st["id"], "seq": st["seq"], "head": st["head"],
             "fp_key": f"actions_anchor|{st['id']}|{st['seq']}",
             "detail": tr("account action log anchored at line {n}", n=st["seq"])}
    with config.locked(LOCK):
        st = load_chain()
        st["anchored"] = {"seq": st.get("seq"), "at": now}
        config.write_json(_chain_path(), st)
    return entry


# ── the vault of small files (the state before a change) ─────────────────────
def _vault_dir() -> Path:
    d = config.state_dir() / VAULT
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def keep_blob(data: bytes) -> str | None:
    """Keep `data` by its SHA-256 (0600); None if it is too big or the vault is full."""
    if data is None or len(data) > BLOB_MAX:
        return None
    sha = hashlib.sha256(data).hexdigest()
    d = _vault_dir()
    p = d / sha
    if p.exists():
        try:
            os.utime(p)
        except OSError:
            pass
        return sha
    if _vault_bytes(d) + len(data) > VAULT_MAX:
        return None
    tmp = d / f".{sha}.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | logchain.NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(tmp, p)
    _vault_size[0] = None
    return sha


_vault_size: list = [None]


def _vault_bytes(d: Path) -> int:
    if _vault_size[0] is None:
        try:
            _vault_size[0] = sum(e.stat().st_size for e in os.scandir(d) if e.is_file())
        except OSError:
            _vault_size[0] = 0
    return _vault_size[0]


def blob(sha: str | None) -> bytes | None:
    if not sha or not re.fullmatch(r"[0-9a-f]{64}", sha):
        return None
    try:
        with open(config.state_dir() / VAULT / sha, "rb") as f:
            data = f.read(BLOB_MAX + 1)
    except OSError:
        return None
    return data if hashlib.sha256(data).hexdigest() == sha else None


def vault_gc(keep: set, horizon: float) -> int:
    """Blobs nobody needs: not in the current view of the files and untouched since `horizon`."""
    n = 0
    try:
        entries = list(os.scandir(_vault_dir()))
    except OSError:
        return 0
    for e in entries:
        if e.name in keep or not re.fullmatch(r"[0-9a-f]{64}", e.name):
            continue
        try:
            if e.stat().st_mtime < horizon:
                os.unlink(e.path)
                n += 1
        except OSError:
            continue
    _vault_size[0] = None
    return n


# ── the collector's state ────────────────────────────────────────────────────
def _state_path() -> Path:
    return config.state_dir() / STATE


_st_cache: dict = {"sig": None, "st": None, "raw": None}


def _file_sig(path: Path) -> tuple | None:
    try:
        s = os.stat(path)
    except OSError:
        return None
    return (str(path), s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)


def load_state() -> dict:
    """The collector's state; in the guard, the copy in memory while the file is the one it last wrote (it is read
    and parsed once, not every sweep)."""
    path = _state_path()
    sig = _file_sig(path)
    if sig is not None and sig == _st_cache["sig"] and isinstance(_st_cache["st"], dict):
        return _st_cache["st"]
    st = config.read_json(path, {})
    st = st if isinstance(st, dict) else {}
    _st_cache.update(sig=sig, st=st, raw=None)
    return st


def _save_state(st: dict) -> None:
    """Written only when it changed (a sweep with nothing new writes nothing)."""
    raw = json.dumps(st, sort_keys=True, ensure_ascii=False, default=str)
    path = _state_path()
    if raw == _st_cache["raw"] and _file_sig(path) == _st_cache["sig"] and _st_cache["sig"] is not None:
        return
    config.write_json(path, st, soft=True)
    _st_cache.update(sig=_file_sig(path), st=st, raw=raw)


def _recent(st: dict, key: str, item: dict, now: float, keep_s: float = 3600.0, cap: int = 400) -> None:
    """A short memory of what helps attribute what comes later (sudo commands, tool runs, account records)."""
    lst = [x for x in st.get(key) or [] if isinstance(x, dict) and now - float(x.get("t") or 0) <= keep_s]
    lst.append(item)
    st[key] = lst[-cap:]


def _mem(st: dict, key: str) -> list[dict]:
    return [x for x in st.get(key) or [] if isinstance(x, dict)]


# ── from login sessions: programs and tools (sessexec) ───────────────────────
HASH_MAX = 64 << 20
_SYSTEMCTL_EFFECT = frozenset({"start", "stop", "restart", "reload", "try-restart", "reload-or-restart", "kill",
                               "isolate"})
_SYSTEMCTL_FILES = frozenset({"enable", "disable", "reenable", "mask", "unmask", "link", "preset", "revert", "edit",
                              "set-default", "add-wants", "add-requires"})
_CTR_VERBS = frozenset({"run", "create", "start", "restart", "exec", "up", "pull", "load", "import"})


def _sha_of(path: str, dev: int | None = None, ino: int | None = None) -> tuple[str | None, bool]:
    """(SHA-256, it is the same inode) of the file now, read without following a link at the end."""
    try:
        fd = os.open(path, os.O_RDONLY | logchain.NOFOLLOW | logchain.CLOEXEC | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None, False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > HASH_MAX:
            return None, False
        same = dev is None or (st.st_dev, st.st_ino) == (dev, ino)
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
        return h.hexdigest(), same
    except OSError:
        return None, False
    finally:
        os.close(fd)


def _packaged(path: str) -> bool:
    """Is it a file a package installed (and the package still says it is)? Without an answer, it is not."""
    try:
        from arx.modules import pkgdb
        return bool(pkgdb.owner(path))
    except Exception:  # noqa: BLE001 - no answer: recorded (better a line too many than a gap)
        return False


def _verb_units(argv: list[str]) -> tuple[str | None, list[str]]:
    words = [a for a in argv[1:] if a and not a.startswith("-")]
    if not words:
        return None, []
    return words[0], words[1:]


def _from_execs(st: dict, now: float, out: list) -> None:
    from arx.modules import sessexec
    for r in sessexec.take():
        luid, ses = r.get("loginuid"), r.get("ses")
        who = who_session(luid, ses, euid=r.get("euid"), pid=r.get("pid"), start=r.get("start"), exe=r.get("exe"))
        base_why = ["kernel_session"] if r.get("pinned") and luid is not None else ["unpinned"]
        sure = STRONG if base_why == ["kernel_session"] else WEAK
        argv = r.get("argv") or []
        if r["kind"] == "file":
            if not r["exe"].startswith(sessexec.DROP_ZONES) and _packaged(r["exe"]):
                continue   # a file of a package (a login script of /etc/update-motd.d, a vendor tool in /opt)
            if _exec_seen(st, r["exe"], r.get("ino"), luid, ses, now):
                continue
            sha, same = _sha_of(r["exe"], r.get("dev"), r.get("ino"))
            why = base_why + (["inode"] if sha and same else [])
            obj = {"path": r["exe"], "dev": r.get("dev"), "ino": r.get("ino"), "sha256": sha if same else None,
                   "size": r.get("size"), "args": _scrub(" ".join(argv[1:16]))[:400]}
            out.append(action("exec_file", who, obj, r["t"], sure, why,
                              {"op": "quarantine", "path": r["exe"], "sha256": sha if same else None},
                              src="exec", boot=r.get("boot"), now=now))
        elif r["kind"] == "svc":
            verb, units = _verb_units(argv)
            if verb in _SYSTEMCTL_FILES:
                _recent(st, "tools", {"t": r["t"], "tool": "systemctl", "verb": verb, "units": units[:20],
                                      "who": who, "sure": sure, "why": base_why}, now, keep_s=600)
            elif verb in _SYSTEMCTL_EFFECT:
                for u in units[:20] or [""]:
                    inverse = {"start": "stop", "restart": None, "stop": "start"}.get(verb)
                    out.append(action("service_cmd", who, {"unit": u, "verb": verb}, r["t"], sure,
                                      base_why + ["names_object"],
                                      {"op": inverse, "unit": u} if inverse else None,
                                      src="exec", boot=r.get("boot"), now=now))
        elif r["kind"] == "ctr":
            verb, rest = _verb_units(argv)
            if verb == "compose":
                verb = rest[0] if rest else verb
            if verb in _CTR_VERBS:
                name = next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "--name"), None) or \
                    next((a.split("=", 1)[1] for a in argv if a.startswith("--name=")), None)
                _recent(st, "tools", {"t": r["t"], "tool": "ctr", "verb": verb, "name": name, "who": who,
                                      "sure": sure, "why": base_why}, now, keep_s=600)
                out.append(action("container_cmd", who, {"tool": os.path.basename(r["exe"]), "verb": verb,
                                                         "name": name,
                                                         "args": _scrub(" ".join(argv[1:16]))[:400]},
                                  r["t"], sure, base_why, None, src="exec", boot=r.get("boot"), now=now))
        elif r["kind"] == "cron":
            target = next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-u"), None) or \
                user_name(r.get("euid") if r.get("euid") not in (None, 0) else luid)
            _recent(st, "tools", {"t": r["t"], "tool": "crontab", "user": target, "who": who, "sure": sure,
                                  "why": base_why}, now, keep_s=600)
    sessexec.alive_check(now)


EXEC_SEEN_S = 600.0


def _exec_seen(st: dict, path: str, ino, luid, ses, now: float) -> bool:
    """The same program of the same session is one line, whether the exec watcher or auditd saw it first."""
    seen = {k: t for k, t in (st.get("exec_seen") or {}).items() if now - float(t) < EXEC_SEEN_S}
    key = f"{path}|{ino}|{luid}|{ses}"
    hit = key in seen
    seen[key] = seen.get(key, now)
    st["exec_seen"] = dict(list(seen.items())[-2000:])
    return hit


def _scrub(text: str) -> str:
    from arx import redact
    return redact.printable(redact.scrub(str(text)))


# ── from the audit log: sudo, su, account tools, rpm, the dpkg lock ──────────
def _from_audit(st: dict, now: float, out: list) -> None:
    from arx.modules import sensors
    try:
        sensors.poll_writers()
        recs = sensors.take_action_records()
    except Exception:  # noqa: BLE001 - without auditd, the other sources go on
        return
    for r in recs:
        typ, t = r.get("type"), float(r.get("t") or now)
        luid, ses = _aid(r.get("auid")), _aid(r.get("ses"))
        uid, pid = _aid(r.get("uid")), _aid(r.get("pid"))
        who = who_session(luid, ses, uid=uid, euid=_aid(r.get("euid")), pid=pid, exe=r.get("exe")) \
            if luid is not None else who_service(uid, pid=pid, exe=r.get("exe"))
        why = ["kernel_audit"] if luid is not None else ["kernel_service"]
        ok = r.get("res") in ("success", "1", None)
        if typ == "USER_CMD" and ok:
            cmd = _scrub(r.get("cmd") or "")[:300]
            _recent(st, "sudo", {"t": t, "who": who, "cmd": cmd}, now)
            out.append(action("sudo", who, {"command": cmd, "cwd": _scrub(r.get("cwd") or "")[:200],
                                            "terminal": r.get("terminal")}, t, STRONG, why, None, src="audit",
                              now=now))
        elif typ == "USER_START" and ok and os.path.basename(str(r.get("exe") or "")) == "su":
            out.append(action("su", who, {"account": r.get("acct")}, t, STRONG, why, None, src="audit", now=now))
        elif typ in ("ADD_USER", "DEL_USER", "USER_MGMT", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_CHAUTHTOK",
                     "CHUSER_ID", "CHGRP_ID", "ACCT_LOCK", "ACCT_UNLOCK") and ok:
            _recent(st, "acct", {"t": t, "type": typ, "acct": r.get("acct"), "id": r.get("id"), "grp": r.get("grp"),
                                 "op": r.get("op"), "who": who, "why": why}, now)
        elif typ == "SOFTWARE_UPDATE" and ok:
            _rpm_action(r, who, why, t, now, out)
        elif typ == "PKGLOCK":
            _recent(st, "pkglock", {"t": t, "who": who, "why": why}, now, keep_s=6 * 3600, cap=200)
        elif typ == "EXEC" and luid is not None and r.get("path"):
            ino = _aid(r.get("inode"))
            if _exec_seen(st, r["path"], ino, luid, ses, now):
                continue
            sha, same = _sha_of(r["path"])
            try:
                cur = os.stat(r["path"]).st_ino
            except OSError:
                cur = None
            bound = bool(sha) and ino is not None and cur == ino
            who = who_session(luid, ses, uid=uid, euid=_aid(r.get("euid")), pid=pid, exe=r.get("exe"))
            out.append(action("exec_file", who, {"path": r["path"], "ino": ino, "sha256": sha if bound else None,
                                                 "args": _scrub(" ".join((r.get("args") or [])[1:16]))[:400]},
                              t, STRONG, ["kernel_audit"] + (["inode"] if bound else []),
                              {"op": "quarantine", "path": r["path"], "sha256": sha if bound else None},
                              src="audit", now=now))


def _aid(v) -> int | None:
    try:
        n = int(str(v))
    except (TypeError, ValueError):
        return None
    return None if n < 0 or n >= UNSET else n


_NEVRA = re.compile(r"^(?P<name>.+)-(?:(?P<epoch>\d+):)?(?P<ver>[^-]+)-(?P<rel>[^-]+)\.(?P<arch>[^.]+)$")


def _rpm_action(r: dict, who: dict, why: list, t: float, now: float, out: list) -> None:
    m = _NEVRA.match(str(r.get("sw") or ""))
    if not m:
        return
    name, ver = m.group("name"), f"{m.group('ver')}-{m.group('rel')}"
    op = str(r.get("op") or "")
    what = {"install": "package_install", "update": "package_upgrade", "remove": "package_remove",
            "erase": "package_remove", "downgrade": "package_downgrade"}.get(op)
    if what is None:
        return
    undo = {"op": "remove", "package": name} if what == "package_install" else \
        {"op": "reinstall", "package": name, "version": ver} if what == "package_remove" else None
    out.append(action(what, who, {"package": name, "version": ver if what != "package_remove" else None,
                                  "before": ver if what == "package_remove" else None, "manager": "rpm"},
                      t, STRONG, why + ["package_record"], undo, src="audit", now=now))


# ── from dpkg's log ──────────────────────────────────────────────────────────
DPKG_LOG = "/var/log/dpkg.log"
APT_HISTORY = "/var/log/apt/history.log"
READ_MAX = 4 << 20
_DPKG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)$")


def _tail(path: str, cur: dict | None) -> tuple[list[str], dict | None]:
    """New complete lines since `cur` ({dev, ino, off}); after a rotation, the rest of the old file first."""
    try:
        s = os.stat(path)
    except OSError:
        return [], cur
    if not cur:
        return [], {"dev": s.st_dev, "ino": s.st_ino, "off": s.st_size}
    parts = []
    if (cur.get("dev"), cur.get("ino")) == (s.st_dev, s.st_ino):
        parts.append((path, cur.get("off", 0) if cur.get("off", 0) <= s.st_size else 0))
    else:
        try:
            o = os.stat(path + ".1")
            if (o.st_dev, o.st_ino) == (cur.get("dev"), cur.get("ino")):
                parts.append((path + ".1", min(cur.get("off", 0), o.st_size)))
        except OSError:
            pass
        parts.append((path, 0))
    lines: list[str] = []
    new = cur
    budget = READ_MAX
    for p, off in parts:
        try:
            with open(p, "rb") as f:
                f.seek(off)
                data = f.read(budget)
                fs = os.fstat(f.fileno())
        except OSError:
            break
        budget -= len(data)
        live = p == path
        used = data.rfind(b"\n") + 1 if live or off + len(data) < fs.st_size else len(data)
        lines += [ln.decode("utf-8", "replace") for ln in data[:used].split(b"\n") if ln]
        new = {"dev": fs.st_dev, "ino": fs.st_ino, "off": off + used}
        if budget <= 0:
            break
    return lines, new


def _local_epoch(text: str) -> float | None:
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None


def _apt_requests(st: dict, now: float) -> None:
    """apt's own note of who asked (Requested-By, from sudo's environment: weak), per package, from history.log."""
    lines, st["apt_cur"] = _tail(APT_HISTORY, st.get("apt_cur"))
    block: dict = {}
    for ln in lines:
        k, _, v = ln.partition(": ")
        if k == "Start-Date":
            block = {"t0": _local_epoch(v.replace("  ", " ").strip())}
        elif k == "End-Date":
            block["t1"] = _local_epoch(v.replace("  ", " ").strip())
            if block.get("by") and block.get("t0"):
                _recent(st, "apt_req", {"t": block["t0"], "t1": block.get("t1") or block["t0"],
                                        "by": block["by"], "pkgs": block.get("pkgs", [])[:400]}, now,
                        keep_s=7 * 86400, cap=200)
            block = {}
        elif k == "Requested-By":
            m = re.match(r"^(\S+) \((\d+)\)", v.strip())
            if m:
                block["by"] = m.group(1)
        elif k in ("Install", "Upgrade", "Remove", "Purge", "Downgrade", "Reinstall"):
            block.setdefault("pkgs", []).extend(p.split(":", 1)[0].strip() for p in re.split(r"\),\s*", v)
                                                if p.strip())


def _pkg_who(st: dict, t: float, package: str, runs: list[dict]) -> tuple[dict, str, list]:
    """Who ran the package manager at `t`: the session run alive then, the audit record of the lock, a sudo command
    of the package tools shortly before, apt's note, or nobody seen."""
    alive = [r for r in runs if os.path.basename(str(r.get("exe"))) == "dpkg"
             and float(r["t"]) - 1 <= t <= float(r.get("exit") or float("inf")) + 1]
    if len(alive) == 1:
        r = alive[0]
        who = who_session(r.get("loginuid"), r.get("ses"), euid=r.get("euid"), pid=r.get("pid"),
                          start=r.get("start"), exe=r.get("exe"))
        if r.get("pinned") and r.get("loginuid") is not None and not r.get("exit_unsure"):
            return who, STRONG, ["kernel_session", "package_run"]
        return who, WEAK, ["package_run", "unpinned"]
    locks = [x for x in _mem(st, "pkglock") if float(x["t"]) <= t + 1]
    if locks:
        last = max(locks, key=lambda x: float(x["t"]))
        if t - float(last["t"]) <= 6 * 3600:
            return last["who"], STRONG, last["why"] + ["package_run"]
    near = [x for x in _mem(st, "sudo") if 0 <= t - float(x["t"]) <= 3600
            and re.search(r"(^|/|\s)(apt|apt-get|aptitude|dpkg|unattended-upgrade)(\s|$)", x.get("cmd") or "")]
    if near:
        return max(near, key=lambda x: float(x["t"]))["who"], WEAK, ["near_command"]
    req = [x for x in _mem(st, "apt_req") if float(x["t"]) - 1 <= t <= float(x.get("t1") or x["t"]) + 1
           and package in (x.get("pkgs") or [])]
    if req:
        by = req[-1]["by"]
        return {"loginuid": None, "user": by}, WEAK, ["requested_by"]
    return {"loginuid": None, "user": None}, WEAK, ["no_session"]


def _from_dpkg(st: dict, now: float, out: list) -> None:
    from arx.modules import sessexec
    lines, st["dpkg_cur"] = _tail(DPKG_LOG, st.get("dpkg_cur"))
    if not lines:
        return
    _apt_requests(st, now)
    runs = sessexec.runs(now)
    for ln in lines:
        m = _DPKG_LINE.match(ln.strip())
        if not m:
            continue
        t = _local_epoch(m.group(1))
        if t is None:
            continue
        op, pkg, v1, v2 = m.group(2), m.group(3).split(":", 1)[0], m.group(4), m.group(5)
        if op == "install" and v1 == "<none>":
            what, before, version = "package_install", None, v2
        elif op == "install" or op == "upgrade":
            what, before, version = "package_upgrade", (None if v1 == "<none>" else v1), v2
            if before and _vercmp(before, version) > 0:
                what = "package_downgrade"
        else:
            what, before, version = "package_remove", (None if v1 == "<none>" else v1), None
            if op == "purge" and before is None:
                continue
        who, sure, why = _pkg_who(st, t, pkg, runs)
        undo = {"op": "remove", "package": pkg} if what == "package_install" else \
            {"op": "install_version", "package": pkg, "version": before} if before else None
        out.append(action(what, who, {"package": pkg, "arch": m.group(3).partition(":")[2] or None,
                                      "version": version, "before": before, "manager": "dpkg"},
                          t, sure, why, undo, src="dpkg", now=now))


def _vercmp(a: str, b: str) -> int:
    """Debian version order, enough to tell an upgrade from a downgrade (dpkg --compare-versions' rules)."""
    def split(v):
        ep, _, rest = v.rpartition(":") if ":" in v else ("0", "", v)
        up, _, rev = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(ep) if ep.isdigit() else 0, up, rev

    def cmp_part(x: str, y: str) -> int:
        while x or y:
            nx = re.match(r"^[^\d]*", x).group(0)
            ny = re.match(r"^[^\d]*", y).group(0)
            for i in range(max(len(nx), len(ny))):
                cx = nx[i] if i < len(nx) else ""
                cy = ny[i] if i < len(ny) else ""
                ox = -1 if cx == "~" else 0 if cx == "" else ord(cx) if cx.isalpha() else ord(cx) + 256
                oy = -1 if cy == "~" else 0 if cy == "" else ord(cy) if cy.isalpha() else ord(cy) + 256
                if ox != oy:
                    return -1 if ox < oy else 1
            x, y = x[len(nx):], y[len(ny):]
            dx = re.match(r"^\d*", x).group(0)
            dy = re.match(r"^\d*", y).group(0)
            if int(dx or 0) != int(dy or 0):
                return -1 if int(dx or 0) < int(dy or 0) else 1
            x, y = x[len(dx):], y[len(dy):]
        return 0
    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return cmp_part(ua, ub) or cmp_part(ra, rb)


# ── from the sensitive files (integrity's view, with auditd's writers) ───────
TASK_GROUPS = frozenset({"cron", "cron_spool", "at_jobs", "anacron"})
UNIT_GROUPS = frozenset({"systemd", "systemd_user"})
KEY_GROUPS = frozenset({"authorized_keys_root", "authorized_keys_users"})
SUDO_GROUPS = frozenset({"sudoers", "sudoers_d"})
SKIP_GROUPS = frozenset({"passwd"})          # accounts: by their meaning (_from_accounts), not as a file
PID1_EXES = ("/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/sbin/init", "/usr/sbin/init")
_SAME = ("sha", "link", "mode", "uid", "gid", "special")


def _now_files() -> dict:
    from arx.modules import integrity, sensors
    snap = integrity.last_snapshot(max_age_s=20.0)
    if snap is None:
        snap = integrity.snapshot(cached=True, writers=sensors.writers_of)[0]
    return snap


def _seen_of(s: dict, path: str) -> dict:
    try:
        ls = os.lstat(path)
        ino, dev = ls.st_ino, ls.st_dev
    except OSError:
        ino = dev = None
    return {"sha": s.get("sha"), "link": s.get("link"), "mode": s.get("mode"), "uid": s.get("uid"),
            "gid": s.get("gid"), "special": s.get("special"), "g": s.get("g"), "ino": ino, "dev": dev}


def _content(path: str) -> bytes | None:
    if path in NEVER_COPY:
        return None
    from arx.modules import integrity
    meta, data = integrity._read_safely(path)
    if meta is None or data is None or int(meta.get("size") or 0) > BLOB_MAX:
        return None
    return data


def _key_fps(data: bytes | None) -> dict[str, str]:
    """fingerprint → key type, of an authorized_keys content."""
    if data is None:
        return {}
    from arx.modules import cfgsem
    parsed = cfgsem.authorized_keys(data.decode("utf-8", "replace"))
    return {e[2]: e[1] for e in (parsed.canon or ()) if len(e) >= 4 and e[0] == "key"}


def _unit_of_path(path: str) -> str:
    return os.path.basename(path)


def _tool_for(st: dict, t0: float, t1: float, match) -> dict | None:
    hits = [x for x in _mem(st, "tools") if t0 - 2 <= float(x["t"]) <= t1 + 2 and match(x)]
    return max(hits, key=lambda x: float(x["t"])) if hits else None


ARX_WHO = {"service": True, "user": "root", "uid": 0, "exe": "arx", "arx": True}
ARX_OWN_S = 3600.0
_arx_did: dict = {}


def note_arx(path: str, now: float | None = None) -> None:
    """Arx itself is about to move or change `path` (its response): the log says so instead of guessing."""
    now = time.time() if now is None else now
    _arx_did[str(path)] = now
    for p in [p for p, t in _arx_did.items() if now - t > ARX_OWN_S]:
        _arx_did.pop(p, None)


def _arx_wrote(path: str, since: float, w: dict | None = None) -> bool:
    if float(_arx_did.get(path, 0)) >= since:
        return True
    if w is None:
        return False
    try:
        from arx.modules.response import actuators
        return bool(actuators.own_write(w.get("pid"), w.get("ppid"), w.get("exe"), w.get("at")))
    except Exception:  # noqa: BLE001
        return False


def _file_who(st: dict, path: str, before: dict | None, after: dict | None, group: str, now: float,
              ) -> tuple[dict, str, list, float]:
    """Who wrote `path` since Arx last saw it, and how sure: auditd's record (the kernel's identity at the write);
    for what systemd or crontab write on behalf of a session, the command of that session that names it; a sudo
    command naming the file (weak); its owner (weak)."""
    from arx.modules import sensors
    since = float((before or {}).get("t") or st.get("started") or now) - 5
    ws = sensors.writers_of(path, since) if after is None else sensors.authors_of(path, since)
    ws = [w for w in ws if w.get("boot") in (None, "?", boot_id()) or float(w.get("at") or 0) >= since]
    t_w = float(ws[-1].get("at") or now) if ws else now
    if _arx_wrote(path, since, ws[-1] if ws else None):
        return dict(ARX_WHO), STRONG, ["arx_itself"], t_w
    unit = _unit_of_path(path)
    tool = None
    # what systemctl writes through systemd is a link (enable, disable, mask, link, add-wants) or a drop-in (edit,
    # revert): a unit file appearing or going is someone else's write
    via_systemd = bool((after or before or {}).get("link")) or ("/" + unit.rsplit(".", 1)[0] in path and ".d/" in path)
    if group in UNIT_GROUPS and via_systemd:
        tool = _tool_for(st, since, now, lambda x: x.get("tool") == "systemctl"
                         and any(u == unit or u + ".service" == unit or path.endswith("/" + u)
                                 for u in x.get("units") or []))
    elif group in TASK_GROUPS and ("/crontabs/" in path or path.startswith("/var/spool/cron/")):
        owner = os.path.basename(path)
        tool = _tool_for(st, since, now, lambda x: x.get("tool") == "crontab" and x.get("user") == owner)
    if ws:
        w = ws[-1]
        auid, ses = _aid(w.get("auid")), _aid(w.get("ses"))
        uid = _aid(w.get("uid"))
        exe = w.get("exe")
        if auid is not None:
            why = ["kernel_audit"]
            if after is not None and w.get("ino") is not None and str(w.get("ino")) == str(after.get("ino")):
                why.append("inode")
            return who_session(auid, ses, uid=uid, euid=_aid(w.get("euid")), pid=_aid(w.get("pid")), exe=exe), \
                STRONG, why, t_w
        if tool is not None and (exe in PID1_EXES or os.path.basename(str(exe)) in ("systemd", "crontab")):
            return tool["who"], tool["sure"], tool["why"] + ["names_object"], t_w
        return who_service(uid, pid=_aid(w.get("pid")), exe=exe), STRONG, ["kernel_service"], t_w
    if tool is not None:
        return tool["who"], tool["sure"], tool["why"] + ["names_object"], float(tool["t"])
    near = [x for x in _mem(st, "sudo") if since <= float(x["t"]) <= now and path in (x.get("cmd") or "")]
    if near:
        x = max(near, key=lambda x: float(x["t"]))
        return x["who"], WEAK, ["near_command", "no_audit"], float(x["t"])
    owner = (after or before or {}).get("uid")
    try:
        mtime = os.lstat(path).st_mtime if after is not None else now
    except OSError:
        mtime = now
    return {"loginuid": None, "user": user_name(owner), "uid": owner}, WEAK, ["owner", "dates", "no_audit"], \
        min(mtime, now)


def _file_actions(path: str, group: str, before: dict | None, after: dict | None, bdata: bytes | None,
                  adata: bytes | None) -> list[tuple[str, dict, dict | None]]:
    """(what, object, undo) of one file change, by what the file is."""
    obj = {"path": path, "group": group, "sha256_before": (before or {}).get("sha"),
           "sha256_after": (after or {}).get("sha"), "dev": (after or before or {}).get("dev"),
           "ino": (after or before or {}).get("ino")}
    if after is not None and "link" in after and after.get("link") is not None:
        obj["link"] = after["link"]
    restore = {"op": "restore", "path": path, "sha256": obj["sha256_before"],
               "blob": (before or {}).get("blob")} if before is not None else \
        {"op": "quarantine", "path": path, "sha256": obj["sha256_after"]}
    remove_new = {"op": "restore", "path": path, "sha256": obj["sha256_before"], "blob": (before or {}).get("blob")}
    created, deleted = before is None, after is None
    if group in KEY_GROUPS:
        b, a = _key_fps(bdata), _key_fps(adata)
        out = [("ssh_key_add", {**obj, "fingerprint": fp, "type": a[fp]},
                {"op": "remove_key", "path": path, "fingerprint": fp, "blob": (after or {}).get("blob")})
               for fp in sorted(set(a) - set(b))]
        out += [("ssh_key_remove", {**obj, "fingerprint": fp, "type": b[fp]},
                 {"op": "add_key", "path": path, "fingerprint": fp, "blob": (before or {}).get("blob")})
                for fp in sorted(set(b) - set(a))]
        if out or (bdata is not None and adata is not None):
            return out
        return [("file_create" if created else "file_delete" if deleted else "file_write", obj,
                 restore if not deleted else remove_new)]
    if group in TASK_GROUPS:
        what = "task_create" if created else "task_remove" if deleted else "task_change"
        return [(what, obj, restore if not deleted else remove_new)]
    if group in UNIT_GROUPS:
        unit = _unit_of_path(path)
        obj["unit"] = unit
        parent = os.path.basename(os.path.dirname(path))
        if (after or before or {}).get("link"):
            if after is not None and after.get("link") == "/dev/null":
                return [("service_mask", obj, {"op": "unmask", "unit": unit})]
            if parent.endswith((".wants", ".requires", ".upholds")):
                if created:
                    return [("service_enable", obj, {"op": "disable", "unit": unit})]
                if deleted:
                    return [("service_disable", obj, {"op": "enable", "unit": unit})]
        what = "service_create" if created else "service_remove" if deleted else "service_change"
        undo = {"op": "disable_quarantine", "unit": unit, "path": path, "sha256": obj["sha256_after"]} if created \
            else remove_new if deleted else restore
        return [(what, obj, undo)]
    if group in SUDO_GROUPS:
        return [("sudo_change", obj, restore if not deleted else remove_new)]
    what = "file_create" if created else "file_delete" if deleted else "file_write"
    return [(what, obj, restore if not deleted else remove_new)]


def _own() -> dict:
    try:
        from arx.modules import integrity
        return integrity.own_artifacts()
    except Exception:  # noqa: BLE001
        return {}


def _from_files(st: dict, now: float, out: list, now_files: dict | None = None, own: dict | None = None) -> None:
    now_files = _now_files() if now_files is None else now_files
    own = _own() if own is None else own
    seen: dict = st.setdefault("files", {})
    init = bool(st.get("files_init"))
    for path in sorted(set(seen) | set(now_files)):
        s = now_files.get(path)
        b = seen.get(path)
        group = (s or b or {}).get("g") or "?"
        if group in SKIP_GROUPS and init:
            if s is not None:
                seen[path] = {**_seen_of(s, path), "t": now}
            continue
        if b is not None and s is not None and all(b.get(k) == s.get(k) for k in _SAME):
            continue
        if s is not None and path in own and own[path] == (f"link:{s.get('link')}" if "link" in s else s.get("sha")):
            seen[path] = {**_seen_of(s, path), "t": now, "blob": None}   # Arx's own file, as Arx wrote it
            continue
        a = _seen_of(s, path) if s is not None else None
        adata = _content(path) if a is not None and a.get("sha") else None
        if a is not None:
            a["blob"] = keep_blob(adata) if adata is not None else None
            a["t"] = now
        if not init:
            seen[path] = a
            continue
        bdata = blob((b or {}).get("blob"))
        who, sure, why, t = _file_who(st, path, b, a, group, now)
        for what, obj, undo in _file_actions(path, group, b, a, bdata, adata):
            out.append(action(what, who, obj, t, sure, why, undo, src="files", now=now))
        if a is None:
            seen.pop(path, None)
        else:
            seen[path] = a
    st["files_init"] = True


# ── accounts, groups and passwords, by their meaning ─────────────────────────
ACCOUNT_FILES = ("/etc/passwd", "/etc/group", "/etc/shadow")


def _sig(path: str) -> list | None:
    try:
        s = os.stat(path)
    except OSError:
        return None
    return [s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def _acct_who(st: dict, path: str, name: str | None, group: str | None, types: tuple, now: float):
    """The audit record of the account tool that names this account (or group), else whoever wrote the file."""
    since = float(st.get("acct_seen_t") or st.get("started") or now) - 5
    hits = [x for x in _mem(st, "acct") if float(x["t"]) >= since and x.get("type") in types
            and (name is None or x.get("acct") == name or x.get("id") == name)
            and (group is None or x.get("grp") in (None, group) or x.get("acct") == group)]
    if hits:
        x = max(hits, key=lambda x: float(x["t"]))
        return x["who"], STRONG, x["why"] + ["names_object"], float(x["t"])
    return _file_who(st, path, {"t": since + 5}, {"ino": None}, "passwd", now)


def _from_accounts(st: dict, now: float, out: list, root: str = "") -> None:
    from arx.modules import users
    sigs = {p: _sig(root + p) for p in ACCOUNT_FILES}
    if sigs == st.get("acct_sigs"):
        return
    accs = {a["name"]: [a["uid"], a["gid"], a["home"], a["shell"]] for a in users.read_passwd(root)}
    groups = {g: sorted(set(m)) for g, (_gid, m) in users.read_groups(root).items()}
    sh = users.read_shadow(root) or {}
    shadow = {n: [v.get("password"), v.get("changed")] for n, v in sh.items()}
    if st.get("acct_sigs") is not None:
        old_a, old_g, old_s = st.get("accounts") or {}, st.get("groups") or {}, st.get("shadow") or {}
        for n in sorted(set(accs) - set(old_a)):
            who, sure, why, t = _acct_who(st, "/etc/passwd", n, None, ("ADD_USER", "USER_MGMT"), now)
            out.append(action("account_create", who, {"account": n, "uid": accs[n][0], "home": accs[n][2],
                                                      "shell": accs[n][3]}, t, sure, why,
                              {"op": "lock_account", "account": n}, src="accounts", now=now))
        for n in sorted(set(old_a) - set(accs)):
            who, sure, why, t = _acct_who(st, "/etc/passwd", n, None, ("DEL_USER", "USER_MGMT"), now)
            out.append(action("account_remove", who, {"account": n, "uid": old_a[n][0]}, t, sure, why,
                              {"op": "restore_account", "account": n, "entry": old_a[n]}, src="accounts", now=now))
        for n in sorted(set(accs) & set(old_a)):
            if accs[n] != old_a[n]:
                fields = [f for f, x, y in zip(("uid", "gid", "home", "shell"), old_a[n], accs[n]) if x != y]
                who, sure, why, t = _acct_who(st, "/etc/passwd", n, None, ("USER_MGMT", "CHUSER_ID"), now)
                out.append(action("account_change", who, {"account": n, "fields": fields,
                                                          "before": dict(zip(("uid", "gid", "home", "shell"),
                                                                             old_a[n])),
                                                          "after": dict(zip(("uid", "gid", "home", "shell"),
                                                                            accs[n]))},
                                  t, sure, why, {"op": "set_account", "account": n, "entry": old_a[n]},
                                  src="accounts", now=now))
        for g in sorted(set(groups) | set(old_g)):
            new, old = set(groups.get(g) or []), set(old_g.get(g) or [])
            for u in sorted(new - old):
                who, sure, why, t = _acct_who(st, "/etc/group", u, g, ("USER_MGMT", "GRP_MGMT", "ADD_GROUP"), now)
                out.append(action("group_add", who, {"account": u, "group": g}, t, sure, why,
                                  {"op": "group_remove", "account": u, "group": g}, src="accounts", now=now))
            for u in sorted(old - new):
                who, sure, why, t = _acct_who(st, "/etc/group", u, g, ("USER_MGMT", "GRP_MGMT", "DEL_GROUP"), now)
                out.append(action("group_remove", who, {"account": u, "group": g}, t, sure, why,
                                  {"op": "group_add", "account": u, "group": g}, src="accounts", now=now))
        for n in sorted(set(shadow) & set(old_s)):
            (pw0, ch0), (pw1, ch1) = old_s[n], shadow[n]
            what = None
            if pw0 != "locked" and pw1 == "locked":
                what, undo = "account_lock", {"op": "unlock_account", "account": n}
            elif pw0 == "locked" and pw1 != "locked":
                what, undo = "account_unlock", {"op": "lock_account", "account": n}
            elif ch0 != ch1 or (pw0 != pw1):
                what, undo = "password_change", None
            if what:
                types = ("USER_CHAUTHTOK", "USER_MGMT", "ACCT_LOCK", "ACCT_UNLOCK")
                who, sure, why, t = _acct_who(st, "/etc/shadow", n, None, types, now)
                out.append(action(what, who, {"account": n}, t, sure, why, undo, src="accounts", now=now))
    st.update(acct_sigs=sigs, accounts=accs, groups=groups, shadow=shadow, acct_seen_t=now)


# ── ports and containers ─────────────────────────────────────────────────────
def _from_ports(st: dict, now: float, out: list) -> None:
    from arx.modules import portwatch
    for r in portwatch.take_actions():
        luid, ses = r.get("loginuid"), r.get("ses")
        if luid is not None:
            who = who_session(luid, ses, euid=r.get("uid"), pid=r.get("pid"), start=r.get("start"), exe=r.get("exe"))
            sure, why = (STRONG, ["kernel_session"]) if r.get("pinned") else (WEAK, ["unpinned"])
        elif r.get("pid") is not None and r.get("pinned"):
            who = who_service(r.get("uid"), pid=r.get("pid"), exe=r.get("exe"), unit=r.get("unit"))
            sure, why = STRONG, ["kernel_service"]
        else:
            who = {"loginuid": None, "user": user_name(r.get("uid")), "uid": r.get("uid")}
            sure, why = WEAK, ["owner"]
        obj = {"port": r.get("port"), "proto": r.get("proto") or "tcp", "host": r.get("host"), "exe": r.get("exe"),
               "item": r.get("item")}
        if r.get("container"):
            obj["container"] = r["container"]
        out.append(action("port_open", who, obj, float(r.get("at") or now), sure, why,
                          {"op": "stop_and_block", "port": r.get("port"), "proto": obj["proto"], "pid": r.get("pid"),
                           "start": r.get("start")}, src="ports", now=now))


DOCKER_DIR = "/var/lib/docker/containers"


def _from_containers(st: dict, now: float, out: list, root: str = "") -> None:
    d = root + DOCKER_DIR
    sig = _sig(d)
    if sig is None or sig == st.get("ctr_sig"):
        return
    try:
        ids = sorted(n for n in os.listdir(d) if re.fullmatch(r"[0-9a-f]{64}", n))[:2048]
    except OSError:
        return
    known = st.get("containers")
    if known is not None:
        from arx.modules import containers
        for cid in sorted(set(ids) - set(known)):
            summ = {}
            try:
                summ = containers._summary(cid) or {}
            except Exception:  # noqa: BLE001 - the container may be gone already
                summ = {}
            name = str(summ.get("name") or "").lstrip("/") or cid[:12]
            try:
                created = os.stat(f"{d}/{cid}").st_mtime
            except OSError:
                created = now
            tool = _tool_for(st, created - 300, created, lambda x: x.get("tool") == "ctr")
            if tool is not None and tool.get("name") and tool["name"] == name:
                who, sure, why = tool["who"], tool["sure"], tool["why"] + ["names_object"]
            elif tool is not None:
                who, sure, why = tool["who"], WEAK, ["near_command"]
            else:
                who, sure, why = {"loginuid": None, "user": None}, WEAK, ["no_session"]
            out.append(action("container_start", who, {"container": name, "id": cid,
                                                       "image": summ.get("image") or summ.get("image_name")},
                              created, sure, why, {"op": "stop_container", "id": cid}, src="containers", now=now))
    st["containers"] = ids
    st["ctr_sig"] = sig


def _from_webroots(st: dict, now: float, out: list) -> None:
    """A new script in the root of a website (from the web root watcher): who wrote it is its owner (weak), or the
    web server itself (a service)."""
    from arx.modules import webroots
    for r in webroots.take_new():
        sha, same = _sha_of(r["path"], r.get("dev"), r.get("ino"))
        owner = r.get("uid")
        out.append(action("file_create", {"loginuid": None, "user": user_name(owner), "uid": owner},
                          {"path": r["path"], "group": "webroot", "dev": r.get("dev"), "ino": r.get("ino"),
                           "sha256_after": sha if same else None}, min(float(r.get("t") or now), now), WEAK,
                          ["owner", "dates", "no_audit"], {"op": "quarantine", "path": r["path"],
                                                           "sha256": sha if same else None},
                          src="webroots", now=now))


# ── the Arx account whose change window was open ─────────────────────────────
WINDOWS_KEEP = 200


def _gate_windows() -> list[dict]:
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "windows"}, timeout=2.0) or {}
    except Exception:  # noqa: BLE001 - without the gate, no window is known
        return []
    return [w for w in r.get("windows") or [] if isinstance(w, dict)]


def _windows(st: dict, acts: list, now: float, fetch=None) -> None:
    """The change window of an Arx account, by its kernel session (the gate records the loginuid and session of
    whoever opened it): what that session did inside it is attributed to the Arx account."""
    if not any(isinstance(a.get("who"), dict) and a["who"].get("ses") is not None for a in acts):
        return
    got = (fetch or _gate_windows)()
    keep = {(w.get("account"), w.get("loginuid"), w.get("ses"), w.get("since")): w for w in _mem(st, "windows")}
    for w in got:
        if all(k in w for k in ("account", "loginuid", "ses", "since", "until")):
            keep[(w["account"], w["loginuid"], w["ses"], w["since"])] = {
                k: w[k] for k in ("account", "loginuid", "ses", "since", "until", "reason") if k in w}
    st["windows"] = sorted(keep.values(), key=lambda w: float(w.get("since") or 0))[-WINDOWS_KEEP:]
    for a in acts:
        who = a.get("who") or {}
        if who.get("ses") is None:
            continue
        t = float((a.get("when") or {}).get("t") or now)
        w = next((w for w in reversed(st["windows"]) if (w.get("loginuid"), w.get("ses")) == (who.get("loginuid"),
                                                                                              who.get("ses"))
                  and float(w["since"]) - 1 <= t <= float(w["until"]) + 1), None)
        if w is not None:
            who["arx_account"] = w["account"]
            a["why"] = list(dict.fromkeys([*a.get("why", []), "arx_window"]))


# ── repeats, the per-account index and the collector ─────────────────────────
COALESCE = frozenset({"sudo", "service_cmd", "file_write", "task_change", "service_change", "port_open",
                      "container_cmd", "sudo_change"})
REPEATS_MAX = 2000


def _rkey(a: dict) -> str:
    who, obj = a.get("who") or {}, a.get("object") or {}
    o = obj.get("path") or obj.get("command") or obj.get("unit") or obj.get("port") or obj.get("verb") or ""
    return json.dumps([a.get("what"), who.get("user"), who.get("ses"), who.get("exe") if who.get("service") else None,
                       str(o)], ensure_ascii=True)


def _coalesce(st: dict, acts: list, now: float) -> list:
    """The same action of the same session on the same object, again within REPEAT_S: counted, and written as one
    line («N more times, the last at …») when the window ends."""
    reps: dict = st.setdefault("repeats", {})
    out = []
    for key in [k for k, r in reps.items() if now - float(r.get("t0") or 0) >= REPEAT_S]:
        r = reps.pop(key)
        if r.get("n"):
            out.append({**r["a"], "repeat": {"n": r["n"], "last": iso(r.get("last"))}, "when": when(r["last"])})
    for a in acts:
        if a.get("what") not in COALESCE:
            out.append(a)
            continue
        key = _rkey(a)
        r = reps.get(key)
        t = float((a.get("when") or {}).get("t") or now)
        if r is not None and now - float(r.get("t0") or 0) < REPEAT_S:
            r["n"] = int(r.get("n") or 0) + 1
            r["last"] = t
            continue
        reps[key] = {"t0": now, "n": 0, "last": t, "a": a}
        out.append(a)
    while len(reps) > REPEATS_MAX:
        reps.pop(next(iter(reps)))
    return out


def _index(st: dict, written: list) -> None:
    idx = st.setdefault("index", {})
    for a in written:
        if a.get("kind") != "action":
            continue
        u = str((a.get("who") or {}).get("user") or "?")
        e = idx.setdefault(u, {"n": 0, "strong": 0, "weak": 0, "first": None, "last": None})
        n = 1 + int((a.get("repeat") or {}).get("n") or 0)
        e["n"] += n
        e["strong" if a.get("certainty") == STRONG else "weak"] += n
        at = (a.get("when") or {}).get("at")
        e["first"] = e["first"] or at
        e["last"] = at


def collect(cfg: dict | None = None, now: float | None = None, notify_send=None) -> list[dict]:
    """One sweep of the guard: what happened since the last one, attributed, sealed and written. The anchor and the
    reminders go to the incident log from here; what is returned is a finding (the log was tampered with)."""
    cfg = config.load_config() if cfg is None else cfg
    s = settings(cfg)
    from arx.modules import sessexec
    sessexec.ENABLED[0] = s["enabled"]
    if not s["enabled"]:
        return []
    now = time.time() if now is None else now
    st = load_state()
    st.setdefault("started", now)
    acts: list[dict] = []
    for fn in (_from_execs, _from_audit, _from_dpkg, _from_files, _from_accounts, _from_ports, _from_containers,
               _from_webroots):
        try:
            fn(st, now, acts)
        except Exception as _err:  # noqa: BLE001 - one source failing never stops the others
            from arx.modules import vitals
            vitals.swallowed(f"actionlog.{fn.__name__}", _err)
    _windows(st, acts, now)
    acts = _coalesce(st, acts, now)
    acts.sort(key=lambda a: float((a.get("when") or {}).get("t") or now))
    overflow = None
    if len(acts) > PER_SWEEP_MAX:
        rest = acts[PER_SWEEP_MAX:]
        acts = acts[:PER_SWEEP_MAX]
        counts: dict = {}
        for a in rest:
            counts[a.get("what")] = counts.get(a.get("what"), 0) + 1
        overflow = {"kind": "actions_overflow", "when": when(now), "counts": counts}
    findings: list[dict] = []
    batch = list(st.pop("pending", None) or []) + acts + ([overflow] if overflow else [])
    if batch:
        try:
            _index(st, append(batch, now))
        except OSError as e:
            # a full disk or a lock that did not come: what was collected waits in the state (bounded) for the next
            # sweep, in order; the sources do not read it again
            st["pending"] = batch[-PENDING_MAX:]
            st["pending_dropped"] = int(st.get("pending_dropped") or 0) + max(0, len(batch) - PENDING_MAX)
            from arx.modules import vitals
            vitals.swallowed("actionlog.collect.append", e)
    for t in take_tamper():
        findings.append(_tamper_finding(t))
    retention_tick(cfg, now, notify_send=notify_send, cst=st)
    _save_state(st)
    if _anchor_due(now):
        quick_check(now)
        for t in take_tamper():
            findings.append(_tamper_finding(t))
    anchor = anchor_tick(now)
    if anchor:
        _rec(anchor)
    return findings


def _anchor_due(now: float) -> bool:
    st = load_chain()
    a = st.get("anchored") or {}
    return bool(st.get("id")) and int(st.get("seq") or 0) > int(a.get("seq") or 0) and \
        not (now - float(a.get("at") or 0) < ANCHOR_EVERY_S and now >= float(a.get("at") or 0))


def _tamper_finding(t: dict) -> dict:
    what = t.get("what")
    text = tr("the account action log started a new chain: its state or its key was lost") if what == "restart" \
        else tr(TAMPER_TEXT.get(what) or TAMPER_TEXT["edited"])
    return {"sev": "crit", "kind": "actions_log_tamper", "detail": text,
            "why": tr("whoever wants to hide what an account did edits or removes its record"),
            "fp_key": f"actions_log_tamper|{what}|{int(time.time() // 3600)}", "target": {"file": LIVE}}


# ── how a line reads ─────────────────────────────────────────────────────────
def _o(o: dict, k: str) -> str:
    from arx.redact import printable
    v = o.get(k)
    return "?" if v is None or v == "" else printable(str(v))[:300]


WHAT_TEXT = {
    "package_install": lambda o: tr("installed package {package} {version}", package=_o(o, "package"),
                                    version=_o(o, "version")),
    "package_upgrade": lambda o: tr("upgraded package {package} from {before} to {version}", package=_o(o, "package"),
                                    before=_o(o, "before"), version=_o(o, "version")),
    "package_downgrade": lambda o: tr("downgraded package {package} from {before} to {version}",
                                      package=_o(o, "package"), before=_o(o, "before"), version=_o(o, "version")),
    "package_remove": lambda o: tr("removed package {package} {before}", package=_o(o, "package"),
                                   before=_o(o, "before")),
    "exec_file": lambda o: tr("ran {path}, which no package installed", path=_o(o, "path")),
    "file_create": lambda o: tr("created {path}", path=_o(o, "path")),
    "file_write": lambda o: tr("changed {path}", path=_o(o, "path")),
    "file_delete": lambda o: tr("deleted {path}", path=_o(o, "path")),
    "task_create": lambda o: tr("created the scheduled task {path}", path=_o(o, "path")),
    "task_change": lambda o: tr("changed the scheduled task {path}", path=_o(o, "path")),
    "task_remove": lambda o: tr("removed the scheduled task {path}", path=_o(o, "path")),
    "service_create": lambda o: tr("created the unit {unit} ({path})", unit=_o(o, "unit"), path=_o(o, "path")),
    "service_change": lambda o: tr("changed the unit {unit} ({path})", unit=_o(o, "unit"), path=_o(o, "path")),
    "service_remove": lambda o: tr("removed the unit {unit} ({path})", unit=_o(o, "unit"), path=_o(o, "path")),
    "service_enable": lambda o: tr("enabled {unit}", unit=_o(o, "unit")),
    "service_disable": lambda o: tr("disabled {unit}", unit=_o(o, "unit")),
    "service_mask": lambda o: tr("masked {unit}", unit=_o(o, "unit")),
    "service_cmd": lambda o: tr("ran systemctl {verb} {unit}", verb=_o(o, "verb"), unit=_o(o, "unit")),
    "ssh_key_add": lambda o: tr("added the SSH key {fingerprint} to {path}", fingerprint=_o(o, "fingerprint"),
                                path=_o(o, "path")),
    "ssh_key_remove": lambda o: tr("removed the SSH key {fingerprint} from {path}", fingerprint=_o(o, "fingerprint"),
                                   path=_o(o, "path")),
    "port_open": lambda o: tr("opened port {port}/{proto} ({exe})", port=_o(o, "port"), proto=_o(o, "proto"),
                              exe=_o(o, "exe")),
    "account_create": lambda o: tr("created the account {account} (uid {uid})", account=_o(o, "account"),
                                   uid=_o(o, "uid")),
    "account_remove": lambda o: tr("removed the account {account}", account=_o(o, "account")),
    "account_change": lambda o: tr("changed the account {account}: {fields}", account=_o(o, "account"),
                                   fields=", ".join(o.get("fields") or []) or "?"),
    "group_add": lambda o: tr("added {account} to the group {group}", account=_o(o, "account"),
                              group=_o(o, "group")),
    "group_remove": lambda o: tr("took {account} out of the group {group}", account=_o(o, "account"),
                                 group=_o(o, "group")),
    "password_change": lambda o: tr("changed the password of {account}", account=_o(o, "account")),
    "account_lock": lambda o: tr("locked the account {account}", account=_o(o, "account")),
    "account_unlock": lambda o: tr("unlocked the account {account}", account=_o(o, "account")),
    "sudo_change": lambda o: tr("changed the sudo rules in {path}", path=_o(o, "path")),
    "sudo": lambda o: tr("ran with sudo: {command}", command=_o(o, "command")),
    "su": lambda o: tr("switched to {account} with su", account=_o(o, "account")),
    "container_start": lambda o: tr("started the container {container} ({image})", container=_o(o, "container"),
                                    image=_o(o, "image")),
    "container_cmd": lambda o: tr("ran {tool} {verb}", tool=_o(o, "tool"), verb=_o(o, "verb")),
}


def describe(a: dict) -> str:
    fn = WHAT_TEXT.get(str(a.get("what")))
    text = fn(a.get("object") or {}) if fn else str(a.get("what"))
    rep = a.get("repeat") or {}
    if rep.get("n"):
        text += " " + tr("({n} more time(s), the last at {last})", n=rep["n"], last=str(rep.get("last") or "?"))
    return text


def reasons(a: dict) -> str:
    return "; ".join(tr(REASONS[w]) for w in a.get("why") or [] if w in REASONS)


def who_text(who: dict) -> str:
    from arx.redact import printable
    if who.get("service"):
        return tr("the service {exe} (uid {uid}), no login session", exe=printable(str(who.get("exe") or "?")),
                  uid=who.get("uid"))
    if who.get("loginuid") is None:
        return tr("{user} (no login session known)", user=printable(str(who.get("user") or "?")))
    out = tr("{user}, session {ses}", user=printable(str(who.get("user") or who.get("loginuid"))),
             ses=who.get("ses") if who.get("ses") is not None else "?")
    if who.get("euid") == 0 and who.get("loginuid") != 0:
        out += " " + tr("(as root)")
    if who.get("arx_account"):
        out += " · " + tr("change window of the Arx account {name}", name=printable(str(who["arx_account"])))
    return out


# ── retention: the reminder every 8 days and the expiry ──────────────────────
def _kept(st: dict) -> list[dict]:
    """The closed days and the live file, as {name, t0, t1, bytes, live}."""
    out = [{**s, "live": False} for s in st.get("segs") or [] if isinstance(s, dict)]
    live = st.get("live") or {}
    if live:
        out.append({"name": LIVE, "t0": live.get("t0"), "t1": live.get("t1"), "bytes": int(st.get("size") or 0),
                    "first": live.get("first"), "last": st.get("seq"), "live": True})
    return out


def status(cfg: dict | None = None, now: float | None = None) -> dict:
    s = settings(cfg)
    now = time.time() if now is None else now
    st = load_chain()
    kept = _kept(st)
    horizon = now - s["retention_days"] * 86400
    expired = [k for k in kept if not k["live"] and float(k.get("t1") or now) < horizon]
    oldest = min((float(k["t0"]) for k in kept if k.get("t0")), default=None)
    nxt = min((float(k["t1"]) for k in kept if k.get("t1") and float(k["t1"]) >= horizon), default=None)
    return {"days": s["retention_days"], "max_bytes": s["max_bytes"], "bytes": sum(int(k.get("bytes") or 0)
                                                                                  for k in kept),
            "oldest": oldest, "next_due": (nxt + s["retention_days"] * 86400) if nxt else None,
            "expired": expired, "files": len(kept), "lines": int(st.get("seq") or 0),
            "removed": (st.get("removed") or [])[-5:]}


def _rec(entry: dict) -> None:
    try:
        from arx.modules import response
        response.record(entry)
    except Exception as _err:  # noqa: BLE001 - the incident log is a second copy: the chain already has it
        from arx.modules import vitals
        vitals.swallowed("actionlog._rec", _err)


def _send(text: str, cfg: dict, notify_send=None) -> None:
    try:
        if notify_send is not None:
            notify_send(text)
            return
        from arx import notify
        notify.send(text, cfg)
    except Exception as _err:  # noqa: BLE001 - a channel down: the reminder is in the log and in arx status
        from arx.modules import vitals
        vitals.swallowed("actionlog._send", _err)


def reminder_text(stt: dict, now: float) -> str:
    if stt["expired"]:
        first = min(float(k.get("t0") or now) for k in stt["expired"])
        last = max(float(k.get("t1") or now) for k in stt["expired"])
        return tr("Arx · account action log: what was recorded from {a} to {b} is {d} days old. Choose what to do with "
                  "it: delete it, export it to a file or send it by mail (Arx asks for the address):  "
                  "arx users expired. To keep it longer instead:  arx users retention --days N",
                  a=_day(first), b=_day(last), d=stt["days"])
    return tr("Arx · account action log: it keeps {d} days. What was recorded on {a} will be deleted on {b}, after "
              "you choose to delete, export or mail it. To keep it longer:  arx users retention --days N",
              d=stt["days"], a=_day(stt["oldest"] or now), b=_day(stt["next_due"] or now))


def retention_tick(cfg: dict | None = None, now: float | None = None, notify_send=None,
                   cst: dict | None = None) -> list[dict]:
    """Each sweep: the live file closes its day, the size cap, the reminder every REMIND_EVERY_S (from the first
    recorded day) and, once something reaches the retention, the notice to choose (repeated with the reminder)."""
    cfg = config.load_config() if cfg is None else cfg
    now = time.time() if now is None else now
    st = load_chain()
    if not st.get("id"):
        return []
    if _rotation_due(st, int(st.get("size") or 0), now) and _matches_live(st):
        append([], now)
        st = load_chain()
    stt = status(cfg, now)
    own_state = cst is None
    cst = load_state() if own_state else cst
    r = cst.setdefault("retention", {})
    if _cap(stt, now, cfg, notify_send, r) and own_state:
        _save_state(cst)
    stt = status(cfg, now)
    if not stt["oldest"]:
        return []
    due = now - float(r.get("reminded") or stt["oldest"]) >= REMIND_EVERY_S
    fresh_expiry = bool(stt["expired"]) and not r.get("expired_noticed")
    if not (due or fresh_expiry):
        if not stt["expired"] and r.pop("expired_noticed", None) is not None and own_state:
            _save_state(cst)
        return []
    r["reminded"] = now
    if stt["expired"]:
        r["expired_noticed"] = now
    if own_state:
        _save_state(cst)
    text = reminder_text(stt, now)
    _send(text, cfg, notify_send)
    kind = "actions_expired" if stt["expired"] else "actions_retention"
    _rec({"kind": kind, "sev": "info", "detail": text, "fp_key": f"{kind}|{int(now // 86400)}",
          "days": stt["days"], "expired": [k["name"] for k in stt["expired"]][:50]})
    return []


CAP_WARN = 0.8       # at this share of the size cap, the administrator is told, with time to act
CAP_REARM = 0.7      # below this, a later approach to the cap is told again


def _cap(stt: dict, now: float, cfg: dict | None = None, notify_send=None, r: dict | None = None) -> bool:
    """The size cap protects the disk, never silently: at CAP_WARN of it the administrator is told (what goes first
    and how to avoid it), and when a day has to go, again, saying whether it had reached its retention. The days go
    oldest first, recorded in the chain and in the incident log. True if the reminder state changed."""
    r = {} if r is None else r
    total, cap = stt["bytes"], stt["max_bytes"]
    changed = False
    st = load_chain()
    segs = list(st.get("segs") or [])
    if total >= CAP_WARN * cap and not r.get("cap_warned") and segs:
        first = segs[0]
        text = tr("Arx · account action log: it takes {mb} MiB of its cap of {cap} MiB ({pct} %). Past the cap, the "
                  "oldest day goes first ({day}), even if it has not reached its retention. To keep everything: "
                  "raise the cap (arx config set actions.max_mb N) or take out what expired (arx users expired).",
                  mb=round(total / (1 << 20), 1), cap=cap >> 20, pct=int(100 * total / cap),
                  day=_day(float(first.get("t0") or now)))
        _send(text, cfg or {}, notify_send)
        _rec({"kind": "actions_size_warning", "sev": "med", "detail": text,
              "fp_key": f"actions_size_warning|{int(now // 86400)}", "bytes": total, "max_bytes": cap})
        r["cap_warned"] = now
        changed = True
    elif total < CAP_REARM * cap and r.pop("cap_warned", None) is not None:
        changed = True
    if total <= cap:
        return changed
    victims = []
    for s in segs:
        if total <= cap:
            break
        victims.append(s)
        total -= int(s.get("bytes") or 0)
    if victims:
        horizon = now - stt["days"] * 86400
        early = [v for v in victims if float(v.get("t1") or now) >= horizon]
        remove(victims, "size_cap", by="arx", now=now)
        text = tr("Arx · account action log: it reached its size cap of {cap} MiB and removed {n} day(s) ({a} to {b}); "
                  "{e} of them had not reached the {d} days of retention. Which days they were stays in the chain. "
                  "To avoid it: arx config set actions.max_mb N",
                  cap=cap >> 20, n=len(victims), a=_day(float(victims[0].get("t0") or now)),
                  b=_day(float(victims[-1].get("t1") or now)), e=len(early), d=stt["days"])
        _send(text, cfg or {}, notify_send)
        r.pop("cap_warned", None)
        changed = True
    return changed


def remove(segs: list[dict], how: str, to: str | None = None, by: str = "root", now: float | None = None) -> dict:
    """Remove closed days from the log: the files go, and a sealed line (and an incident) says which ones, with their
    lines, size and SHA-256, how (deleted, exported to…, mailed to…, size cap) and who decided."""
    now = time.time() if now is None else now
    names = {s["name"] for s in segs}
    gone = []
    with config.locked(LOCK):
        st = load_chain()
        keep = []
        for s in st.get("segs") or []:
            if s.get("name") not in names:
                keep.append(s)
                continue
            path = config.state_dir() / s["name"]
            got = _file_sha(path)
            info = {k: s.get(k) for k in ("name", "first", "last", "t0", "t1", "bytes", "sha256")}
            info.update(how=how, at=iso(now), by=by, **({"to": to} if to else {}))
            if got is not None and got[0] != s.get("sha256"):
                info["changed"] = got[0]
            try:
                path.unlink()
            except FileNotFoundError:
                info["missing"] = True
            gone.append(info)
        st["segs"] = keep
        st["removed"] = ((st.get("removed") or []) + gone)[-REMOVED_KEEP:]
        config.write_json(_chain_path(), st)
        if gone:
            append([{"kind": "actions_removed", "when": when(now), "how": how, "by": by,
                     **({"to": to} if to else {}), "segments": gone}], now)
    if gone:
        _rec({"kind": "actions_removed", "sev": "med" if how == "size_cap" else "info",
              "fp_key": "actions_removed|" + ",".join(sorted(g["name"] for g in gone))[:300],
              "detail": tr("account action log: {n} day(s) removed ({how})", n=len(gone), how=how),
              "segments": [{k: g.get(k) for k in ("name", "first", "last", "sha256", "bytes")} for g in gone],
              "how": how, "by": by})
    return {"removed": gone}


def export_bytes(segs: list[dict]) -> bytes:
    """The days, gzip-compressed JSON lines, after a first line that says what they are."""
    buf = io.BytesIO()
    import socket
    head = {"arx_actions_export": 1, "host": socket.gethostname(), "made": iso(time.time()),
            "segments": [{k: s.get(k) for k in ("name", "first", "last", "t0", "t1", "bytes", "sha256")}
                         for s in segs]}
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write((json.dumps(head, ensure_ascii=False) + "\n").encode("utf-8"))
        for s in segs:
            try:
                with open(config.state_dir() / s["name"], "rb") as f:
                    shutil.copyfileobj(f, gz)
            except OSError:
                continue
    return buf.getvalue()


EMAIL_RE = re.compile(r"^[^@\s,;<>\"']{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


def mail_sink(cfg: dict) -> dict | None:
    return next((s for s in ((cfg.get("export") or {}).get("sinks") or [])
                 if isinstance(s, dict) and s.get("type") == "smtp" and s.get("host") and s.get("from")), None)


def mail(segs: list[dict], to: str, cfg: dict, sender=None) -> None:
    """Send the days by mail through the SMTP server configured for Arx (arx export add smtp …), in parts of at most
    MAIL_PART_BYTES. Raises if the server refuses."""
    from arx.export import sinks, transports
    spec = mail_sink(cfg)
    if spec is None:
        raise LookupError("no smtp")
    data = export_bytes(segs)
    parts = [data[i:i + MAIL_PART_BYTES] for i in range(0, len(data), MAIL_PART_BYTES)] or [b""]
    first = _day(min(float(s.get("t0") or 0) for s in segs))
    last = _day(max(float(s.get("t1") or 0) for s in segs))
    send = sender or transports.send_mail
    import socket
    host = socket.gethostname()
    for i, part in enumerate(parts, 1):
        name = f"arx-actions-{host}-{first}-{last}.jsonl.gz" + (f".part{i}of{len(parts)}" if len(parts) > 1 else "")
        send(spec["host"], spec.get("port"), spec.get("security", "starttls"), spec["from"], [to],
             tr("Arx · account action log of {host}, {a} to {b} ({i}/{n})", host=host, a=first, b=last, i=i,
                n=len(parts)),
             tr("The account action log of {host} from {a} to {b}, which reached its retention. It is attached, "
                "compressed (gzip, one JSON line per action, chained). Part {i} of {n}: join the parts in order "
                "before decompressing.", host=host, a=first, b=last, i=i, n=len(parts)),
             spec.get("user"), sinks.secret(spec.get("name", ""), "password"), spec.get("ca"),
             attachments=[(name, part, "application", "gzip")])


# ── before Arx (only weak: what the system's own records say) ────────────────
def before_arx(account: str, started: float | None, root: str = "", limit: int = 30) -> list[dict]:
    """What the system's records say the account did before Arx recorded anything: packages apt says it asked for
    (Requested-By, from sudo's environment), its crontab and its authorized_keys (owner and date). Never reverted on
    its own."""
    out: list[dict] = []
    started = time.time() if started is None else started
    try:
        for p in (root + APT_HISTORY, root + APT_HISTORY + ".1"):
            with open(p, "rb") as f:
                data = f.read(READ_MAX)
            block: dict = {}
            for raw in data.split(b"\n"):
                ln = raw.decode("utf-8", "replace")
                k, _, v = ln.partition(": ")
                if k == "Start-Date":
                    block = {"t": _local_epoch(v.replace("  ", " ").strip())}
                elif k == "Requested-By":
                    m = re.match(r"^(\S+) \((\d+)\)", v.strip())
                    block["by"] = m.group(1) if m else None
                elif k in ("Install", "Upgrade", "Remove", "Purge") and block.get("by") == account \
                        and block.get("t") and block["t"] < started:
                    pkgs = [x.split(":", 1)[0].strip() for x in re.split(r"\),\s*", v) if x.strip()]
                    out.append({"t": block["t"], "text": tr("apt says it asked to {op}: {pkgs}", op=k.lower(),
                                                            pkgs=", ".join(pkgs[:8]) + (" …" if len(pkgs) > 8 else ""))
                                })
    except OSError:
        pass
    for p in (f"{root}/var/spool/cron/crontabs/{account}", f"{root}/var/spool/cron/{account}"):
        try:
            s = os.lstat(p)
        except OSError:
            continue
        if s.st_mtime < started:
            out.append({"t": s.st_mtime, "text": tr("its crontab {path} was last changed", path=p[len(root):])})
    try:
        home = pwd.getpwnam(account).pw_dir if not root else None
    except KeyError:
        home = None
    for name in ("authorized_keys", "authorized_keys2"):
        p = f"{home}/.ssh/{name}" if home else None
        if not p:
            continue
        try:
            s = os.lstat(p)
        except OSError:
            continue
        if s.st_mtime < started:
            out.append({"t": s.st_mtime, "text": tr("{path} was last changed", path=p)})
    out.sort(key=lambda x: x["t"])
    return out[-limit:]


# ── the commands ─────────────────────────────────────────────────────────────
def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _raw():
    import sys
    from arx import term
    return sys.stdout._raw if isinstance(sys.stdout, term.Painter) else sys.stdout


def _line(a: dict) -> str:
    from arx.redact import printable
    w = a.get("when") or {}
    t = w.get("t")
    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if isinstance(t, (int, float)) else "?"
    sure = tr("strong") if a.get("certainty") == STRONG else tr("weak")
    return f"{stamp} · {printable(describe(a))} · {sure}: {printable(reasons(a))}"


def actions_cli(account: str | None = None, days: int | None = None, as_json: bool = False,
                limit: int = 200) -> int:
    """`arx users actions [account]`: what an account did, with how sure Arx is; without an account, a line each."""
    if not _is_root():
        print(tr("arx users actions needs root (the action log is Arx's, in its state directory)"))
        return 2
    from arx.redact import printable
    st, cst = load_chain(), load_state()
    since = time.time() - days * 86400 if days else None
    if account is None:
        idx = cst.get("index") or {}
        if as_json:
            _raw().write(json.dumps({"accounts": idx, "retention": _status_json()}, ensure_ascii=False,
                                    indent=1) + "\n")
            return 0
        print(tr("▸ Arx: what each account did ({n} recorded action(s) · nothing is changed)",
                 n=sum(int(e.get("n") or 0) for e in idx.values())))
        if not idx:
            print(tr("  Nothing recorded yet: Arx records what accounts do from the moment it guards the server."))
        for u, e in sorted(idx.items(), key=lambda kv: -int(kv[1].get("n") or 0)):
            print(tr("  {user}: {n} · strong {s} · weak {w} · last {last}", user=printable(u), n=e.get("n", 0),
                     s=e.get("strong", 0), w=e.get("weak", 0), last=str(e.get("last") or "?")))
        print(tr("\n  One account:  arx users actions <account>     Retention:  arx users retention"))
        return 0
    acts = read(account, since)
    shown = acts[-limit:]
    before = before_arx(account, float(cst.get("started") or time.time()))
    if as_json:
        _raw().write(json.dumps({"account": account, "actions": shown, "total": len(acts),
                                 "before_arx": before, "chain": st.get("id")}, ensure_ascii=False, indent=1) + "\n")
        return 0
    strong = sum(1 for a in acts if a.get("certainty") == STRONG)
    print(tr("▸ Arx: what {name} did ({n} action(s) · {s} strong · {w} weak · nothing is changed)",
             name=printable(account), n=len(acts), s=strong, w=len(acts) - strong))
    if len(acts) > len(shown):
        print(tr("  (the last {n}; all of them with --json, or fewer days with --days)", n=len(shown)))
    for a in shown:
        print("  " + _line(a))
        print("      " + printable(who_text(a.get("who") or {})))
    if not acts:
        print(tr("  Arx has recorded nothing done by {name}.", name=printable(account)))
    if before:
        print(tr("\n  Before Arx (only weak: what the system's records say; never undone on its own):"))
        for b in before:
            print(f"    · {_day(b['t'])} {printable(b['text'])}")
    print(tr("\n  strong: the kernel's identity at that instant and the exact object; weak: shown, never undone on "
             "its own."))
    return 0


def _status_json(now: float | None = None) -> dict:
    s = status(now=now)
    return {"days": s["days"], "bytes": s["bytes"], "max_bytes": s["max_bytes"], "oldest": iso(s["oldest"]),
            "next_due": iso(s["next_due"]), "expired": [k["name"] for k in s["expired"]], "files": s["files"]}


def retention_cli(days: int | None = None, change=None) -> int:
    """`arx users retention [--days N]`: how long the action log keeps what it records, and changing it (through the
    configuration, with an Arx account: `change(key, value)` is config_cli.change)."""
    if not _is_root():
        print(tr("arx users actions needs root (the action log is Arx's, in its state directory)"))
        return 2
    if days is not None:
        if not RETENTION_MIN <= days <= RETENTION_MAX:
            print(tr("The retention goes from {a} to {b} days.", a=RETENTION_MIN, b=RETENTION_MAX))
            return 1
        if change is None:
            from arx.modules import config_cli
            change = config_cli.change
        ok, msg = change("actions.retention_days", str(int(days)), by="cli")
        print(("✓ " if ok else "⚠ ") + msg)
        if not ok:
            return 1
    s = status()
    print(tr("▸ Arx: the account action log keeps {d} days ({mb} MiB of at most {cap} MiB, {n} line(s)).",
             d=s["days"], mb=round(s["bytes"] / (1 << 20), 1), cap=s["max_bytes"] >> 20, n=s["lines"]))
    if s["oldest"]:
        print(tr("  The oldest is from {a}.", a=_day(s["oldest"])))
    if s["expired"]:
        print(tr("  {n} day(s) reached the retention and wait for your choice:  arx users expired", n=len(s["expired"])))
    elif s["next_due"]:
        print(tr("  The next day reaches it on {b}; Arx reminds you every 8 days and asks before deleting.",
                 b=_day(s["next_due"])))
    return 0


def expired_cli(choice: str | None = None, to: str | None = None, output: str | None = None, authorize=None,
                ask=None, cfg: dict | None = None, sender=None) -> int:
    """`arx users expired [delete|export|mail]`: what reached the retention, and the administrator's choice."""
    if not _is_root():
        print(tr("arx users actions needs root (the action log is Arx's, in its state directory)"))
        return 2
    ask = input if ask is None else ask
    cfg = config.load_config() if cfg is None else cfg
    s = status(cfg)
    if not s["expired"]:
        print(tr("Nothing in the account action log has reached its {d} days.", d=s["days"]))
        return 0
    segs = s["expired"]
    first = _day(min(float(k.get("t0") or 0) for k in segs))
    last = _day(max(float(k.get("t1") or 0) for k in segs))
    print(tr("▸ Arx: {n} day(s) of the account action log ({a} to {b}, {mb} MiB) reached its {d} days.",
             n=len(segs), a=first, b=last, mb=round(sum(int(k.get("bytes") or 0) for k in segs) / (1 << 20), 2),
             d=s["days"]))
    if choice is None:
        print(tr("  What do you want to do with them?  delete · export (to a file) · mail (Arx asks for the address)"))
        try:
            choice = ask(tr("  Your choice: ")).strip().lower()
        except EOFError:
            return 1
        choice = {"borrar": "delete", "exportar": "export", "correo": "mail", "enviar": "mail"}.get(choice, choice)
    if choice not in ("delete", "export", "mail"):
        print(tr("Choose delete, export or mail."))
        return 1
    who = authorize("configure", f"users expired {choice}") if authorize is not None else "root"
    if not who:
        return 1
    by = who if isinstance(who, str) else "root"
    if choice == "delete":
        remove(segs, "delete", by=by)
        print(tr("✓ Deleted. The chain keeps which days they were, with their SHA-256."))
        return 0
    if choice == "export":
        if not output:
            default = f"arx-actions-{first}-{last}.jsonl.gz"
            try:
                output = ask(tr("  File to write ({default}): ", default=default)).strip() or default
            except EOFError:
                return 1
        path = os.path.abspath(output)
        if path.startswith(str(config.state_dir()) + os.sep) or os.path.lexists(path):
            print(tr("⚠ {path} already exists or is inside Arx's state: choose another file.", path=path))
            return 1
        data = export_bytes(segs)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | logchain.NOFOLLOW, 0o600)
        try:
            logchain._write_all(fd, data)
        finally:
            os.close(fd)
        remove(segs, "export", to=path, by=by)
        print(tr("✓ Exported to {path} ({n} bytes, gzip) and removed from the log.", path=path, n=len(data)))
        return 0
    if mail_sink(cfg) is None:
        print(tr("⚠ Arx has no mail server to send it through. Add one with  arx export add smtp <name> --host … "
                 "--from …  and choose again; nothing was removed."))
        return 1
    if not to:
        try:
            to = ask(tr("  Which address should Arx send it to? ")).strip()
        except EOFError:
            return 1
    if not EMAIL_RE.fullmatch(to or ""):
        print(tr("⚠ That is not a mail address: nothing was sent or removed."))
        return 1
    try:
        mail(segs, to, cfg, sender=sender)
    except Exception as e:  # noqa: BLE001 - the server refused: nothing is removed
        from arx.redact import printable, scrub
        print(tr("⚠ The mail could not be sent ({err}): nothing was removed.", err=printable(scrub(str(e)))[:200]))
        return 1
    remove(segs, "mail", to=to, by=by)
    print(tr("✓ Sent to {to} and removed from the log.", to=to))
    return 0


def verify_cli(as_json: bool = False) -> int:
    if not _is_root():
        print(tr("arx users actions needs root (the action log is Arx's, in its state directory)"))
        return 2
    r = verify()
    if as_json:
        _raw().write(json.dumps(r, ensure_ascii=False, indent=1) + "\n")
        return 0 if r["ok"] else 1
    if r["ok"]:
        print(tr("✓ The account action log is whole: {n} line(s) in {f} file(s), {a} anchor(s) in the incident log "
                 "match.", n=r["lines"], f=r["files"], a=r["anchors"]))
        return 0
    print(tr("✗ The account action log is not what Arx wrote:"))
    from arx.redact import printable
    for p in r["problems"]:
        print("  · " + printable(p))
    return 1
