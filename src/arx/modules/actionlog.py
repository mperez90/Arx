"""Arx · actionlog — what each account did on this server, and how sure Arx is (0.1.3, F2; internal design in
DevelopDocs/coord/0.1.3-diseno-informe-usuarios.md, §5, with the decisions of 2026-12-20).

Each action is one line of `actions.jsonl`, chained like the incident log: every line carries the hash of the one
before it and an HMAC with a key that moves forward every EPOCH_S and is overwritten in place (logchain's primitives),
so removing, reordering or editing a line breaks the chain from there, and whoever is root later does not have the key
of earlier lines. The key is the gate's once the gate holds a key for this chain (it seals and checks through
gatesign); until then it lives in the state directory. Every new chain is an incident, compared with the last chain
the incident log knows; a day that is gone counts as removed only if a sealed line of the chain AND its incident name
it with its SHA-256. The head of the chain is anchored in the incident log every ANCHOR_EVERY_S (only its sequence
number and hash: the content never leaves the server unless the administrator exports it), and the incident log goes
to the witness. `arx users actions --verify` walks the files on the disk, the removals and the anchors.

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
(`actions.max_mb`) protects the disk: past it, the programs accounts without privileges ran from where anyone can
drop one go first (those of whoever went past its quota before anyone else's), then the days that reached their retention; what
has high value and has not reached its retention never goes. Each step is recorded in the chain and the incident log.
What an account does without privileges is rationed per account and day, so no account pushes out another's lines;
what a source could not keep, and where the record has a hole (the guard started again, the log was turned off), is
a sealed line with its count.
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import collections
import io
import json
import marshal
import os
import pwd
import re
import secrets
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import config, memo, obstime, statefile
from arx.i18n import N_, tr
from arx.modules import logchain, sameinode, treeops, vitals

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
RETENTION_KEY = "actions.retention_days"
MAX_MB = 256
MAX_MB_MIN, MAX_MB_MAX = 16, 65536
REMIND_EVERY_S = 8 * 86400
REPEAT_S = 600.0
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
    "loginuid_changed": N_("root changed the login identity of that session: it does not prove who it was"),
    "scheduled": N_("a scheduled job (cron or at): it runs as the account; who wrote the job is said apart"),
    "no_login": N_("a process with no login session: it does not say on whose behalf"),
    "via_container": N_("written through a container: the session that ran the container command, by closeness"),
    "tool_unconfirmed": N_("the command's result is not known"),
    "before_root": N_("one of the last programs that account ran before it went to root: never left out"),
    "via_service": N_("written by a unit that systemd-run launched for that session"),
    "hash_size": N_("too big to read its SHA-256: kept by its device and inode"),
    "hash_budget": N_("too many programs at once to read each one: kept by its device and inode"),
}
LIFECYCLE = ("actions_chain_start", "actions_chain_cont", "actions_log_tamper", "actions_removed", "actions_compacted",
             "actions_gap", "actions_lost")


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
    """A process with no login session: listed under the service (its unit, or its program), never under the account
    it runs as (`systemd-run --uid=alice` is not alice)."""
    label = unit or (os.path.basename(str(exe)) if exe else None) or "?"
    out = {"service": True, "uid": uid, "user": f"service:{label}", "runs_as": user_name(uid)}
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


class KeyUnreadable(OSError):
    """The key is there but cannot be read (the kernel refuses it: it belongs to the gate). Never taken for a missing
    key: that would start a new chain."""


def _read_key() -> tuple[int, bytes] | None:
    try:
        fd = os.open(_key_path(), os.O_RDONLY | logchain.NOFOLLOW | logchain.CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise KeyUnreadable(e.errno, str(e)) from None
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


# ── who seals: the gate (its key never leaves it) or, until the gate offers it, the local key ────────────────────
# The contract with gatesign (dev/0.1.2-gatesign-r2): the same lc_* operations as the incident log with chain="actions"
# and the gate's own actions.key: lc_genesis, lc_seal (data or content {ep, seq, head, items: [[entry, extra|None]]},
# up to 512) → {chains}, lc_evolve, lc_check (up to 64, open to anyone with a cap) and lc_state, whose «chains» says
# whether the gate understands it. Until then, the local key: the hook is this one function.
GATE = object()      # the key, when it is the gate's


class GateRefused(OSError):
    """The gate did not seal what was asked, as asked: nothing is written (the lines wait for the next sweep)."""

SEAL_BATCH = 512
CHECK_BATCH = 64
_gate_seen = memo.Memo(60.0)


def _gate_seals() -> bool:
    def known() -> bool:
        from arx.modules import gatesign   # 0.1.2 · gatesign: the gate holds the signing keys
        return gatesign.held() and "actions" in (gatesign.ask("lc_state", chain="actions").get("chains") or [])
    # no gatesign, or a gate that does not answer: the local key, and it is asked again soon
    return bool(_gate_seen.get("actions", known, False))


def _key() -> tuple[int, object] | None:
    if _gate_seals():
        from arx.modules import gatesign
        r = gatesign.ask("lc_state", chain="actions")
        return (int(r["ep"]), GATE) if type(r.get("ep")) is int else None
    return _read_key()


def _seal_body(entry: dict, st: dict, k: tuple[int, object], extra: dict | None = None) -> dict:
    ep, key = k
    chain = {"seq": int(st["seq"]) + 1, "ep": ep, "prev": st["head"], **(extra or {})}
    body = {**entry, FIELD: chain}
    chain["mac"] = logchain.mac_of(key, body)
    st["seq"], st["head"] = chain["seq"], logchain.head_of(body)
    return body


def _seal_many(items: list[dict], st: dict, k: tuple[int, object]) -> list[bytes]:
    """The lines in a row: with the local key one by one; with the gate's, in batches (the gate seals the same chain
    this process would write, and it is checked before it is written)."""
    if k[1] is not GATE:
        return [logchain._line_bytes(_seal_body(e, st, k)) for e in items]
    from arx.modules import gatesign
    out: list[bytes] = []
    for i in range(0, len(items), SEAL_BATCH):
        part = [json.loads(json.dumps(e)) for e in items[i:i + SEAL_BATCH]]
        r = gatesign.ask("lc_seal", chain="actions", body={"ep": k[0], "seq": st["seq"], "head": st["head"],
                                                           "kd2": None, "items": [[e, None] for e in part]})
        chains = r.get("chains")
        if not isinstance(chains, list) or len(chains) != len(part):
            raise GateRefused("seal")
        for e, got in zip(part, chains):
            want = {"seq": st["seq"] + 1, "ep": k[0], "prev": st["head"]}
            if not isinstance(got, dict) or any(got.get(n) != v for n, v in want.items()) \
                    or not isinstance(got.get("mac"), str):
                raise GateRefused("seal")
            body = {**e, FIELD: {**want, "mac": got["mac"]}}
            st["seq"], st["head"] = want["seq"], logchain.head_of(body)
            out.append(logchain._line_bytes(body))
    return out


def _seal(entry: dict, st: dict, k: tuple[int, object], extra: dict | None = None) -> bytes:
    return logchain._line_bytes(_seal_body(entry, st, k, extra))


def mac_checks(bodies: list[dict], k: tuple[int, object] | None) -> list:
    """Do these lines carry the seal of the key of now? [True | False | None (another epoch, or no answer)]."""
    if k is None:
        return [None] * len(bodies)
    if k[1] is GATE:
        from arx.modules import gatesign
        out: list = []
        for i in range(0, len(bodies), CHECK_BATCH):
            part = bodies[i:i + CHECK_BATCH]
            try:
                got = gatesign.ask("lc_check", chain="actions", body={"bodies": part}).get("checks") or []
            except Exception:  # noqa: BLE001 - no answer: not checkable now
                got = []
            out += [g if isinstance(g, bool) else None for g in got[:len(part)]] + [None] * (len(part) - len(got))
        return out
    return [None if (b.get(FIELD) or {}).get("ep") != k[0] else
            hmac.compare_digest(str((b.get(FIELD) or {}).get("mac") or ""), logchain.mac_of(k[1], b))
            for b in bodies]


def _evolve(st: dict, k: tuple[int, object], now: float) -> tuple[int, object]:
    """The key moves forward when lines are written and its epoch is over; the old one is overwritten in place."""
    if now - float(st.get("ep_at") or 0) < EPOCH_S and not (now < float(st.get("ep_at") or 0) - 600):
        return k
    ep, key = k
    if key is GATE:
        from arx.modules import gatesign
        r = gatesign.ask("lc_evolve", chain="actions", ep=int(ep))
        new = (int(r.get("ep") or ep + 1), GATE)
    else:
        new = (ep + 1, logchain.evolve2(key, ep))
        _write_key(*new)
    st["ep"], st["ep_at"] = new[0], now
    return new


def _genesis(now: float) -> tuple[dict, tuple[int, object]]:
    cid = secrets.token_hex(8)
    if _gate_seals():
        from arx.modules import gatesign
        gatesign.ask("lc_genesis", chain="actions")
        k: tuple[int, object] = (0, GATE)
    else:
        key = secrets.token_bytes(32)
        _write_key(0, key)
        k = (0, key)
    st = {"id": cid, "seq": 0, "head": logchain.genesis_prev(cid), "ep": 0, "ep_at": now, "segs": [],
          "live": None, "removed": [], "anchored": {"seq": 0, "at": 0}}
    return st, k


def _incidents_path() -> Path:
    from arx.modules import response
    return response._incidents_path()


def last_known_chain() -> dict | None:
    """The last chain of this log the incident log knows (its start, an anchor or a removal: what the witness has)."""
    best = None
    for kind in ("actions_chain_start", "actions_anchor", "actions_removed", "actions_compacted"):
        try:
            rec = logchain.last_record(_incidents_path(), kind, max_bytes=16 << 20)
        except Exception:  # noqa: BLE001 - without the incident log, nothing to compare with
            rec = None
        seq = ((rec or {}).get(FIELD) or {}).get("seq")
        if rec and rec.get("chain") and isinstance(seq, int) and (best is None or seq > best[0]):
            best = (seq, rec)
    return best[1] if best else None


def _problem(fd: int, fst: os.stat_result, st: dict) -> dict | None:
    """Is the live file what Arx left? (another file at its path, cut, lines added by someone, the end edited)"""
    size = fst.st_size
    expected = int(st.get("size") or 0)
    found = {"size": size, "expected": expected}
    if st.get("ino") is not None and st.get("ino") != fst.st_ino:   # not the disk number: it changes from boot to boot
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
               "edited": N_("a line of the account action log was edited or removed (its chain breaks there)"),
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
    if not size or not live or not treeops.may_tidy():   # an order closes no day: the guardian does, in its next round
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
    try:
        os.rename(src, dst)
    except PermissionError as e:      # an order on its own closes no day: the guardian does, in its next round
        vitals.counted("actionlog._rotate", e)
        return None
    seg = {"name": name, "first": live.get("first"), "last": st["seq"], "t0": live.get("t0"), "t1": live.get("t1"),
           "bytes": got[1], "sha256": got[0], "head": st["head"], "o": obstime.mark()}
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
    started = None
    with config.locked(LOCK):
        st, k = load_chain(), _key()
        lines: list[bytes] = []
        if not st.get("id") or k is None:
            if not treeops.may_tidy() and live_path().exists() and live_path().stat().st_size:
                return []   # what is there is set aside, and the new chain started, by the guardian: never by an order
            prior = st if st.get("id") else None
            known = last_known_chain()   # what the incident log (and the witness) says existed: not the state file
            st, k = _genesis(now)
            start = {"kind": "actions_chain_start", "when": when(now), "id": st["id"]}
            had = (prior or {}).get("id") or (known or {}).get("chain")
            if prior is not None or live_path().exists() or known is not None:
                start["restarted"] = {"had_id": had, "had_seq": (prior or {}).get("seq") or (known or {}).get("seq")}
                tampers.append({"what": "restart", "had": start["restarted"]})
            started = {"chain": st["id"], "had": had}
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
            sealed = [{"kind": "actions_log_tamper", "when": when(now), **t} for t in tampers
                      if t.get("what") != "restart"] + entries
            lines += _seal_many(sealed, st, k)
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
    if started is not None:
        # every start of a chain goes to the incident log (and the witness) with its id and its first head: a chain
        # deleted whole, state and key included, is then a start that names a chain the witness had
        _rec({"kind": "actions_chain_start", "sev": "high" if started["had"] else "info", "chain": started["chain"],
              "had": started["had"], "seq": st["seq"], "head": st["head"],
              "fp_key": f"actions_chain_start|{started['chain']}",
              "detail": tr("account action log: a new chain {id} starts", id=started["chain"]) if not started["had"]
              else tr("account action log: a new chain {id} starts where {had} was", id=started["chain"],
                      had=started["had"])})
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
    return (s.st_ino, s.st_size) == (st.get("ino"), st.get("size"))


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


def disk_files() -> list[Path]:
    """The closed days as they are on the disk (by name, oldest first) and the live file: not the state's list, which
    root can write."""
    d = config.state_dir()
    try:
        names = sorted(n for n in os.listdir(d) if SEG_RE.match(n))
    except OSError:
        names = []
    out = [d / n for n in names]
    if live_path().exists():
        out.append(live_path())
    return out


def _sealed_removals(paths: list[Path]) -> tuple[dict[str, str], set]:
    """What sealed lines of the chain say Arx did to closed days: name → SHA-256 of each day it removed, and each
    compaction (name, SHA-256 after, SHA-256 the day was born with, head and number of its last line)."""
    out: dict[str, str] = {}
    comp: set = set()
    for p in paths:
        for obj in _lines(p, b'"actions_'):
            if obj.get("kind") not in ("actions_removed", "actions_compacted") or \
                    not isinstance((obj.get(FIELD) or {}).get("seq"), int):
                continue
            for g in obj.get("segments") or []:
                if not isinstance(g, dict) or not g.get("name"):
                    continue
                if obj["kind"] == "actions_removed":
                    out[str(g["name"])] = str(g.get("sha256") or "")
                else:
                    comp.add(_comp_key(g))
    return out, comp


def _seg_t0(name: str) -> float | None:
    m = SEG_RE.match(name)
    if not m:
        return None
    import calendar
    try:
        return float(calendar.timegm(time.strptime(m.group(1), "%Y%m%dT%H%M%SZ")))
    except ValueError:
        return None


def _attested_cap() -> tuple[bool, int | None]:
    """(does the gate govern this server with accounts, the cap in config.json if the gate says an account left it as it
    is now). Root writing a «config_changed» line with Arx's own code never went through the gate; what an account set
    did."""
    from arx import accounts
    try:
        if not accounts.governed():
            return False, None
        if not accounts.attested("config"):
            return True, None
        mb = (config.load_config() or {}).get("actions", {}).get("max_mb", MAX_MB)
    except Exception:  # noqa: BLE001 - without the gate's word, no lowering counts
        return True, None
    return True, (max(MAX_MB_MIN, min(MAX_MB_MAX, mb)) << 20) if type(mb) is int else None


_cap_changes = logchain.Follower(("config_changed",), lambda r: r.get("key") == "actions.max_mb")


def recorded_caps() -> list[tuple[float, int]]:
    """[(when, cap in bytes)] of each change of actions.max_mb that went through Arx's configuration (config_changed in
    the incident log, which the witness has): the cap is what those say, not what a file edited by hand says. With a
    gate that governs, a line that lowers the cap below what the gate vouches for now (the config.json an account left)
    never went through it: it does not count, and without the gate's word no lowering does."""
    try:
        recs = _cap_changes.records(_incidents_path())
    except Exception:  # noqa: BLE001
        recs = []
    governed, vouched = _attested_cap()
    out = []
    for r in recs:
        mb = MAX_MB if r.get("new") is None else r.get("new")
        if type(mb) is not int:
            continue
        try:
            t = datetime.fromisoformat(str(r.get("at") or "").replace("Z", "+00:00")).timestamp()
        except ValueError:
            continue
        cap = max(MAX_MB_MIN, min(MAX_MB_MAX, mb)) << 20
        if governed and cap < (MAX_MB << 20) and (vouched is None or cap < vouched):
            continue
        out.append((t, cap))
    return sorted(out)


def recorded_cap(t: float, caps: list | None = None) -> int:
    caps = recorded_caps() if caps is None else caps
    cap = MAX_MB << 20
    for when_, c in caps:
        if when_ <= t:
            cap = c
    return cap


def _false_caps(paths: list[Path]) -> list[str]:
    """The days a sealed line says the size cap took out while the log was under its cap. Nothing a removal line says
    of itself is trusted (root running Arx's code in its own process can make it say anything): the size of the log at
    that moment is recomputed from what is sealed (the size of each day in the line that closes it, and in the
    removals; the live part, the place of that line in its file), and the cap from the changes that went through Arx's
    configuration."""
    sizes: dict[str, int] = {}
    events: list = []
    for p in paths:
        off = 0
        try:
            with open(p, "rb") as f:
                for raw in f:
                    obj = logchain.parse(raw.rstrip(b"\n"))
                    if isinstance(obj, dict) and isinstance((obj.get(FIELD) or {}).get("seq"), int):
                        k = obj.get("kind")
                        if k == "actions_chain_cont":
                            c = obj.get("cont") or {}
                            if c.get("name") and type(c.get("bytes")) is int:
                                sizes[str(c["name"])] = c["bytes"]
                        elif k in ("actions_removed", "actions_compacted"):
                            for g in obj.get("segments") or []:
                                if isinstance(g, dict) and g.get("name"):
                                    b = g.get("bytes_before") if k == "actions_compacted" else g.get("bytes")
                                    if type(b) is int:
                                        sizes.setdefault(str(g["name"]), b)
                            events.append((float((obj.get("when") or {}).get("t") or 0), obj, p.name, off))
                    off += len(raw)
        except OSError:
            continue
    caps = recorded_caps()
    gone: set = set()
    out = []
    for t, obj, fname, off in events:
        names = [str(g.get("name")) for g in obj.get("segments") or [] if isinstance(g, dict)]
        alive = sum(b for n, b in sizes.items() if n not in gone and n != fname and (_seg_t0(n) or 0) < t)
        total = alive + off
        claims_cap = obj.get("kind") == "actions_compacted" or obj.get("how") == "size_cap"
        if claims_cap and total <= recorded_cap(t, caps):
            out += names
        if obj.get("kind") == "actions_removed":
            gone |= set(names)
        else:
            for g in obj.get("segments") or []:
                if isinstance(g, dict) and g.get("name") and type(g.get("bytes")) is int:
                    sizes[str(g["name"])] = g["bytes"]
    return out


def _comp_key(g: dict) -> tuple:
    return (str(g.get("name")), str(g.get("sha256") or ""), str(g.get("orig") or ""), str(g.get("head") or ""),
            g.get("last") if isinstance(g.get("last"), int) else None)


def _incident_view() -> tuple[dict[str, str], list[dict], dict | None, set]:
    """From the incident log (what the witness has): the removals (name → SHA-256), the anchors, the last chain and
    the compactions."""
    try:
        recs = logchain.records(_incidents_path(), ("actions_anchor", "actions_removed", "actions_chain_start",
                                                    "actions_compacted"))
    except Exception:  # noqa: BLE001 - without the incident log, nothing to compare with
        recs = []
    removed: dict[str, str] = {}
    comp: set = set()
    anchors = []
    last = None
    _chains_seen.clear()
    for r in recs:
        if r.get("chain"):
            _chains_seen[str(r["chain"])] = r
        if r.get("kind") == "actions_removed":
            for g in r.get("segments") or []:
                if isinstance(g, dict) and g.get("name"):
                    removed[str(g["name"])] = str(g.get("sha256") or "")
        elif r.get("kind") == "actions_compacted":
            for g in r.get("segments") or []:
                if isinstance(g, dict) and g.get("name"):
                    comp.add(_comp_key(g))
        elif r.get("kind") == "actions_anchor" and isinstance(r.get("seq"), int):
            anchors.append(r)
        if r.get("chain"):
            last = r
    return removed, anchors, last, comp


_chains_seen: dict = {}      # chain id → its last incident, from the last _incident_view


def _born(name: str, sha: str | None, comps: set) -> str | None:
    """The SHA-256 a day was born with (the one the next day names), through its compactions."""
    for c in comps:
        if c[0] == name and c[1] == sha:
            return c[2]
    return sha


def verify(macs: bool = True, live: bool = True) -> dict:
    """Walk the files on the disk as one chain: each line's `prev` is the hash of the one before, the numbers follow,
    each file names the one before it (its size and SHA-256), a missing day counts as removed only if a sealed
    actions_removed line of the chain AND its incident name it with that SHA-256, every anchor in the incident log
    matches its line, the chain is the last one the incident log knows, and the lines of the current epoch carry
    the seal of the key (the gate's, through its verifier, once it holds it)."""
    st = load_chain()
    paths = disk_files()
    problems: list[str] = []
    sealed_removed, sealed_comp = _sealed_removals(paths)
    inc_removed, anchors, last, inc_comp = _incident_view()
    comps = sealed_comp & inc_comp      # a compaction counts only if the chain AND the witness have it
    for name in _false_caps(paths):
        problems.append(tr("{name} was taken out «by the size cap» while the log was under its cap", name=name))
    n, head, seq, chain_id = 0, None, None, None
    heads: dict[int, str] = {}
    prev_name, prev_sha = None, None
    first_seq = None
    current_epoch: list[dict] = []
    k = None
    if macs:
        try:
            k = _key()
        except Exception:  # noqa: BLE001 - unreadable here: not checkable from this process
            k = None
    for idx, path in enumerate(paths):
        got = _file_sha(path)
        comp = next((c for c in comps if got and c[0] == path.name and c[1] == got[0]), None)
        file_first = True
        # without `live`, the closed days and only the first line of the live file (which names the last day): the
        # rest of the live file has its own walk, in quick_check
        first_only = not live and path == live_path()
        for obj in _lines(path):
            if first_only and not file_first:
                break
            n += 1
            ch = obj.get(FIELD) or {}
            s = ch.get("seq")
            if not isinstance(s, int):
                problems.append(tr("a line without its seal in {name}", name=path.name))
                continue
            if comp is not None and not file_first:
                # a day the size cap compacted: its kept lines in order; the day as a whole is the SHA-256 that the
                # sealed line and the witness have, and the next day follows its last line as it was born
                if seq is not None and s <= seq:
                    problems.append(tr("line {n} comes after {m}: lines are missing or out of order", n=s, m=seq))
                head, seq = logchain.head_of(obj), s
                heads[s] = head
                if k is not None and ch.get("ep") == k[0]:
                    current_epoch.append(obj)
                continue
            if file_first:
                kind = obj.get("kind")
                if kind == "actions_chain_start":
                    if idx:
                        problems.append(tr("{name} starts another chain in the middle", name=path.name))
                    chain_id = str(obj.get("id") or "")
                    head, seq = logchain.genesis_prev(chain_id), s - 1
                elif kind == "actions_chain_cont":
                    cont = obj.get("cont") or {}
                    chain_id = chain_id or str(obj.get("id") or "")
                    cname, csha = str(cont.get("name") or ""), str(cont.get("sha256") or "")
                    if idx == 0:
                        # the day before is gone: only if Arx removed it, sealed in the chain and told the witness
                        if _born(cname, sealed_removed.get(cname), comps) != csha or \
                                _born(cname, inc_removed.get(cname), comps) != csha:
                            problems.append(tr("the oldest kept file continues {name}, which Arx's retention never "
                                               "removed", name=cname))
                        head, seq = ch.get("prev"), s - 1
                    elif cname != prev_name or csha != prev_sha:
                        problems.append(tr("{name} does not name the file before it as it is (its SHA-256 is another)",
                                       name=path.name))
                elif idx == 0:
                    problems.append(tr("{name} does not start where a chain starts or continues", name=path.name))
                file_first = False
            if seq is not None and s != seq + 1:
                problems.append(tr("line {n} comes after {m}: lines are missing or out of order", n=s, m=seq))
            if head is not None and ch.get("prev") != head:
                problems.append(tr("line {n} does not follow the one before it (edited or removed)", n=s))
            head, seq = logchain.head_of(obj), s
            heads[s] = head
            first_seq = s if first_seq is None else first_seq
            if k is not None and ch.get("ep") == k[0]:
                current_epoch.append(obj)
        prev_name, prev_sha = path.name, (got or ("", 0))[0]
        if comp is not None:
            prev_sha = comp[2]
            if comp[4] is not None:
                head, seq = comp[3], comp[4]
    for old in [c for c in _chains_seen if chain_id and c != chain_id]:
        # each chain the incident log (and the witness) knows and that is not the one on the disk: what it had is gone
        problems.append(tr("the chain {old} that the incident log anchored is gone: this is another one ({new})",
                           old=old, new=chain_id))
    if last is not None and not paths and live:
        problems.append(tr("the chain {old} that the incident log anchored is gone: there is no log", old=str(
            last.get("chain"))))
    checked = 0
    for a in anchors:
        if a.get("chain") != chain_id:
            continue
        if seq is not None and a["seq"] > seq and live:
            problems.append(tr("the incident log anchored line {n}, but the log ends at {m}: lines are missing",
                               n=a["seq"], m=seq))
            continue
        h = heads.get(a["seq"])
        if h is None:
            continue
        checked += 1
        if h != a.get("head"):
            problems.append(tr("line {n} is not the one anchored in the incident log on {at}", n=a["seq"],
                               at=str(a.get("at") or "?")))
    seals = 0
    for ok, obj in zip(mac_checks(current_epoch, k), current_epoch):
        if ok is True:
            seals += 1
        elif ok is False:
            problems.append(tr("line {n} does not carry the seal of the log's key", n=(obj.get(FIELD) or {})
                               .get("seq")))
    if live and st.get("seq") is not None and seq is not None and seq != st.get("seq"):
        problems.append(tr("the chain ends at line {n} but Arx wrote up to {m}", n=seq, m=st.get("seq")))
    return {"ok": not problems, "lines": n, "files": len(paths), "last": seq, "anchors": checked, "seals": seals,
            "problems": problems[:50], "id": chain_id}


SEG_CHECK_S = 86400.0


def quick_check(now: float | None = None) -> list[dict]:
    """Before each anchor: the live file follows from its first line to the head Arx wrote (an edit in the middle
    keeps the size and the last line: only the chain shows it), and its chain is the one the incident log anchored
    last; once a day, the whole walk of verify (days on the disk, removals, anchors). What is wrong goes in as a sealed
    tamper line (and an incident, by the caller)."""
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
    try:
        last = logchain.last_record(_incidents_path(), "actions_anchor", max_bytes=8 << 20)
    except Exception:  # noqa: BLE001
        last = None
    if last and last.get("chain") and last["chain"] != st["id"]:
        found.append({"what": "restart", "had": last["chain"]})
    cst = load_state()
    if now - float(cst.get("seg_checked") or 0) >= SEG_CHECK_S:
        r = verify(macs=False, live=False)
        if not r["ok"]:
            found.append({"what": "segment", "problems": r["problems"][:5]})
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
    if 0 <= now - float(a.get("at") or 0) < ANCHOR_EVERY_S:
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
    config.write_file(p, data)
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
                n += bool(treeops.remove(e.path))
        except OSError:
            continue
    _vault_size[0] = None
    return n


# ── the collector's state ────────────────────────────────────────────────────
def _state_path() -> Path:
    return config.state_dir() / STATE


_st_cache: dict = {"sig": None, "st": None}     # and «raw», the text this process last wrote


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
    _st_cache.pop("raw", None)
    _st_cache.update(sig=sig, st=st)
    return st


def _print_of(st: dict):
    """What tells one state from another. Binary, without references: the text form of a whole state costs thirty times
    more, and here it is only compared. What it cannot hold (it is not plain data) goes by the text."""
    try:
        return marshal.dumps(st, 2)
    except ValueError:
        return json.dumps(st, sort_keys=True, ensure_ascii=False, default=str)


def _save_state(st: dict) -> None:
    """Written only when it changed (a sweep with nothing new writes nothing)."""
    raw = _print_of(st)
    path = _state_path()
    if raw == _st_cache.get("raw") and _file_sig(path) == _st_cache["sig"] and _st_cache["sig"] is not None:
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


HASH_BUDGET = 256 << 20     # bytes read to hash programs in one sweep; past it, a program goes by its inode
HASH_ROOT_SHARE = 0.75      # of it, kept for what runs as root: programs of accounts cannot spend it
HASH_CACHE_MAX = 4096
_hash_cache: "collections.OrderedDict[tuple, str]" = collections.OrderedDict()
_hash_left = [HASH_BUDGET]
_hash_user_left = [int(HASH_BUDGET * (1 - HASH_ROOT_SHARE))]


def _sha_of(path: str, dev: int | None = None, ino: int | None = None,
            root: bool = True) -> tuple[str | None, bool, tuple | None, str | None]:
    """(SHA-256, it is the inode that ran, (dev, ino) of what was read, why there is no hash) of the program at `path`.
    The path is held first without opening it and only a regular file is reopened (safepath): a directory on the way
    can be an account's, and a device in its place is never opened (opening some already acts). By its inode: the same
    content under another name (a hard link) is read once, from a cache; and at most HASH_BUDGET bytes per sweep."""
    from arx.modules import safepath
    got = safepath.open_regular(path, expect=(dev, ino) if dev is not None and ino is not None else None,
                                strict=False)
    if got is None:
        return None, False, None, None
    fd, fst = got
    try:
        ident = (fst.st_dev, fst.st_ino)
        same = dev is None or ident == (dev, ino)
        if fst.st_size > HASH_MAX:
            return None, same, ident, "hash_size"
        key = (fst.st_dev, fst.st_ino, fst.st_size, fst.st_mtime_ns, fst.st_ctime_ns)
        sha = _hash_cache.get(key)
        if sha is not None:
            _hash_cache.move_to_end(key)
            return sha, same, ident, None
        if fst.st_size > _hash_left[0] or (not root and fst.st_size > _hash_user_left[0]):
            return None, same, ident, "hash_budget"
        _hash_left[0] -= fst.st_size
        if not root:
            _hash_user_left[0] -= fst.st_size
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            h.update(b)
        sha = h.hexdigest()
        _hash_cache[key] = sha
        while len(_hash_cache) > HASH_CACHE_MAX:
            _hash_cache.popitem(last=False)
        return sha, same, ident, None
    except OSError:
        return None, False, None, None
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
        if luid is not None and r.get("slice_uid") is not None and r["slice_uid"] != luid:
            # the session belongs to one account and the login identity says another: root wrote /proc/<pid>/loginuid
            base_why, sure = base_why + ["loginuid_changed"], WEAK
        tool_id = {"pid": r.get("pid"), "start": r.get("start"), "euid": r.get("euid")}
        argv = r.get("argv") or []
        if r["kind"] == "file":
            if not r["exe"].startswith(sessexec.DROP_ZONES) and _packaged(r["exe"]):
                continue   # a file of a package (a login script of /etc/update-motd.d, a vendor tool in /opt)
            if _exec_seen(st, r["exe"], r.get("ino"), luid, ses, now):
                continue
            sha, same, _ident, skip = _sha_of(r["exe"], r.get("dev"), r.get("ino"), root=r.get("euid") == 0)
            why = base_why + (["inode"] if sha and same else []) + ([skip] if skip else [])
            obj = {"path": r["exe"], "dev": r.get("dev"), "ino": r.get("ino"), "sha256": sha if same else None,
                   "size": r.get("size"), "args": _scrub(" ".join(argv[1:16]))[:400]}
            out.append(action("exec_file", who, obj, r["t"], sure, why,
                              {"op": "quarantine", "path": r["exe"], "sha256": sha if same else None},
                              src="exec", boot=r.get("boot"), now=now))
        elif r["kind"] == "svc":
            verb, units = _verb_units(argv)
            if verb in _SYSTEMCTL_FILES:
                _recent(st, "tools", {"t": r["t"], "tool": "systemctl", "verb": verb, "units": units[:20],
                                      "who": who, "sure": sure, "why": base_why, **tool_id}, now, keep_s=600)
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
                                      "sure": sure, "why": base_why, "mounts": _ctr_mounts(argv), **tool_id}, now,
                        keep_s=600)
                out.append(action("container_cmd", who, {"tool": os.path.basename(r["exe"]), "verb": verb,
                                                         "name": name,
                                                         "args": _scrub(" ".join(argv[1:16]))[:400]},
                                  r["t"], sure, base_why, None, src="exec", boot=r.get("boot"), now=now))
        elif r["kind"] == "run":
            # systemd-run: what the transient unit does runs under PID 1, with no login session; it goes under the
            # session that launched it (by the unit it names, or by closeness)
            unit = _opt(argv, ("--unit", "-u"))
            runs_as = _opt(argv, ("--uid",))
            cmd = [a for a in argv[1:] if not a.startswith("-")]
            _recent(st, "tools", {"t": r["t"], "tool": "systemd-run", "unit": unit, "who": who, "sure": sure,
                                  "why": base_why, **tool_id}, now, keep_s=600)
            out.append(action("service_run", who, {"unit": unit, "runs_as": runs_as,
                                                   "command": _scrub(" ".join(argv[1:16]))[:400]},
                              r["t"], sure, base_why + (["names_object"] if cmd else []), None, src="exec",
                              boot=r.get("boot"), now=now))
        elif r["kind"] == "cron":
            target = next((argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-u"), None) or \
                user_name(r.get("euid") if r.get("euid") not in (None, 0) else luid)
            _recent(st, "tools", {"t": r["t"], "tool": "crontab", "user": target, "who": who, "sure": sure,
                                  "why": base_why, **tool_id}, now, keep_s=600)
        elif r["kind"] == "ssh":   # 0.1.3 (B49): a machine the account had not gone to
            from arx.modules import accthabits
            host = accthabits.new_dest(who.get("user"), r["host"], r["t"])
            if host is not None:
                out.append(action("ssh_out", who, {"host": host}, r["t"], sure, base_why, None, src="exec",
                                  boot=r.get("boot"), now=now))
    sessexec.alive_check(now)


def _opt(argv: list[str], names: tuple) -> str | None:
    """The value of an option (--unit X, --unit=X, -u X) in a command line."""
    for i, a in enumerate(argv[1:], 1):
        for n in names:
            if a == n and i + 1 < len(argv):
                return argv[i + 1]
            if n.startswith("--") and a.startswith(n + "="):
                return a[len(n) + 1:]
    return None


def _ctr_mounts(argv: list[str]) -> list[str]:
    """The host folders a container command binds into the container (-v SRC:DST, --mount source=SRC)."""
    out = []
    for i, a in enumerate(argv):
        val = None
        if a in ("-v", "--volume", "--mount") and i + 1 < len(argv):
            val = argv[i + 1]
        elif a.startswith(("--volume=", "--mount=")):
            val = a.split("=", 1)[1]
        if not val:
            continue
        if a.startswith("--mount"):
            fields = dict(x.partition("=")[::2] for x in val.split(","))
            src = fields.get("source") or fields.get("src") or ""
        else:
            src = val.split(":", 1)[0]
        if src.startswith("/"):
            out.append(os.path.normpath(src))
    return out[:20]


EXEC_SEEN_S = 600.0
EXEC_SEEN_MAX = 20000
_exec_seen_d: "collections.OrderedDict[tuple, float]" = collections.OrderedDict()


def _exec_seen_prune(now: float) -> None:
    """Once per sweep: what is older than EXEC_SEEN_S goes (oldest first, so it stops at the first young one)."""
    while _exec_seen_d:
        k, t = next(iter(_exec_seen_d.items()))
        if now - t < EXEC_SEEN_S and len(_exec_seen_d) <= EXEC_SEEN_MAX:
            break
        _exec_seen_d.popitem(last=False)


def _exec_seen(st: dict, path: str, ino, luid, ses, now: float) -> bool:
    """The same program (by its inode) of the same session is one line, whether the exec watcher or auditd saw it
    first. Constant time per exec."""
    key = (str(ino) if ino is not None else path, luid, ses)
    if key in _exec_seen_d:
        return True
    _exec_seen_d[key] = now
    return False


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
        why = ["kernel_audit"] if luid is not None else ["kernel_service", "no_login"]
        sure_a = STRONG if luid is not None else WEAK
        ok = r.get("res") in ("success", "1", None)
        if typ == "USER_CMD" and ok:
            cmd = _scrub(r.get("cmd") or "")[:300]
            _recent(st, "sudo", {"t": t, "who": who, "cmd": cmd}, now)
            out.append(action("sudo", who, {"command": cmd, "cwd": _scrub(r.get("cwd") or "")[:200],
                                            "terminal": r.get("terminal")}, t, sure_a, why, None, src="audit",
                              now=now))
        elif typ == "USER_START" and ok and os.path.basename(str(r.get("exe") or "")) == "su":
            out.append(action("su", who, {"account": r.get("acct")}, t, sure_a, why, None, src="audit", now=now))
        elif typ in ("ADD_USER", "DEL_USER", "USER_MGMT", "ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_CHAUTHTOK",
                     "CHUSER_ID", "CHGRP_ID", "ACCT_LOCK", "ACCT_UNLOCK") and ok:
            _recent(st, "acct", {"t": t, "type": typ, "acct": r.get("acct"), "id": r.get("id"), "grp": r.get("grp"),
                                 "op": r.get("op"), "who": who, "why": why, "sure": sure_a}, now)
        elif typ == "SOFTWARE_UPDATE" and ok:
            _rpm_action(r, who, why, t, now, out)
        elif typ == "PKGLOCK":
            _recent(st, "pkglock", {"t": t, "who": who, "why": why}, now, keep_s=6 * 3600, cap=200)
        elif typ == "LOGIN":
            _login(st, r, t, now, out)
        elif typ == "EXEC" and luid is not None and r.get("path"):
            ino = _aid(r.get("inode"))
            if _exec_seen(st, r["path"], ino, luid, ses, now):
                continue
            sha, _same, ident, skip = _sha_of(r["path"], root=_aid(r.get("euid")) == 0)
            bound = bool(sha) and ino is not None and ident is not None and ident[1] == ino
            who = who_session(luid, ses, uid=uid, euid=_aid(r.get("euid")), pid=pid, exe=r.get("exe"))
            out.append(action("exec_file", who, {"path": r["path"], "ino": ino, "sha256": sha if bound else None,
                                                 "args": _scrub(" ".join((r.get("args") or [])[1:16]))[:400]},
                              t, STRONG, ["kernel_audit"] + (["inode"] if bound else []) + ([skip] if skip else []),
                              {"op": "quarantine", "path": r["path"], "sha256": sha if bound else None},
                              src="audit", now=now))


SES_KEEP_S = 7 * 86400


def _ses_mem(st: dict, key: str, now: float) -> dict:
    d = {k: v for k, v in (st.get(key) or {}).items() if isinstance(v, dict) and now - float(v.get("t") or 0)
         < SES_KEEP_S}
    st[key] = dict(list(d.items())[-2000:])
    return st[key]


def _login(st: dict, r: dict, t: float, now: float, out: list) -> None:
    """A loginuid changed by root is an action of its own (and what that session does next is weak); the session of a
    cron or at job is «scheduled»."""
    new_ses = _aid(r.get("ses"))
    if r.get("changed"):
        old, new = _aid(r.get("old_auid")), _aid(r.get("auid"))
        who = who_session(old, _aid(r.get("old_ses")), uid=_aid(r.get("uid")), pid=_aid(r.get("pid")),
                          exe=r.get("exe") or None)
        out.append(action("loginuid_change", who, {"pid": _aid(r.get("pid")), "from": user_name(old),
                                                   "to": user_name(new), "ses": new_ses}, t, STRONG,
                          ["kernel_audit"], None, src="audit", now=now))
        if new_ses is not None:
            _ses_mem(st, "forged_ses", now)[str(new_ses)] = {"t": t, "from": user_name(old), "to": user_name(new)}
    if r.get("scheduled") and new_ses is not None:
        _ses_mem(st, "sched_ses", now)[str(new_ses)] = {"t": t, "user": user_name(_aid(r.get("auid"))),
                                                        "exe": r.get("exe")}


def _downgrade(st: dict, acts: list, now: float) -> None:
    """What a session with a forged login identity, or a scheduled job, did: never strong, and said why. The job's
    author is the last one who wrote that account's crontab, when Arx saw it."""
    forged, sched = st.get("forged_ses") or {}, st.get("sched_ses") or {}
    if not (forged or sched):
        return
    by = st.get("cron_by") or {}
    for a in acts:
        who = a.get("who") or {}
        ses = who.get("ses")
        if ses is None or a.get("what") == "loginuid_change":
            continue
        if str(ses) in forged:
            a["certainty"] = WEAK
            a["why"] = list(dict.fromkeys([*a.get("why", []), "loginuid_changed"]))
            who["loginuid_forged"] = forged[str(ses)]
        if str(ses) in sched:
            a["certainty"] = WEAK
            a["why"] = list(dict.fromkeys([*a.get("why", []), "scheduled"]))
            who["scheduled"] = True
            if by.get(str(who.get("user"))):
                who["job_by"] = by[str(who.get("user"))]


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
                      t, STRONG if who.get("loginuid") is not None else WEAK, why + ["package_record"], undo,
                      src="audit", now=now))


# ── from dpkg's log ──────────────────────────────────────────────────────────
DPKG_LOG = "/var/log/dpkg.log"
APT_HISTORY = "/var/log/apt/history.log"
READ_MAX = 4 << 20
_DPKG_LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (install|upgrade|remove|purge) (\S+) (\S+) (\S+)$")


def _cursor(st: os.stat_result, off: int, handle: dict | None, tail: str | None) -> dict:
    return {"dev": st.st_dev, "ino": st.st_ino, "off": off, **({"handle": handle} if handle else {}),
            **({"tail": tail} if tail else {})}


def _tail(path: str, cur: dict | None) -> tuple[list[str], dict | None]:
    """New complete lines since `cur` ({dev, ino, off, handle, tail}); after a rotation, the rest of the old file first."""
    try:
        s = os.stat(path)
    except OSError:
        return [], cur
    if not cur:
        return [], _cursor(s, s.st_size, sameinode.handle(path), sameinode.tail(path, s.st_size))
    parts = []
    if sameinode.same_log(path, s, cur):
        parts.append((path, cur.get("off", 0) if cur.get("off", 0) <= s.st_size else 0))
    else:
        try:
            o = os.stat(path + ".1")
            if sameinode.same_log(path + ".1", o, cur):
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
                fs, handle = os.fstat(f.fileno()), sameinode.handle(f.fileno())
                live = p == path
                used = data.rfind(b"\n") + 1 if live or off + len(data) < fs.st_size else len(data)
                tail = sameinode.tail(f.fileno(), off + used)
        except OSError:
            break
        budget -= len(data)
        lines += [ln.decode("utf-8", "replace") for ln in data[:used].split(b"\n") if ln]
        new = _cursor(fs, off + used, handle, tail)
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
            sure = STRONG if (last.get("who") or {}).get("loginuid") is not None else WEAK
            return last["who"], sure, last["why"] + ["package_run"] + ([] if sure == STRONG else ["no_login"])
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


SECRET_SCAN_S = 2.0      # CPU per sweep to look for secrets in what is copied; past it, nothing more is copied
_secret_left = [SECRET_SCAN_S]


def has_secret(data: bytes) -> bool:
    """The file holds something the redaction takes out (a password, a token, a key): the vault never keeps it, only
    its hash, so the secret does not stay in a copy once it is gone from the file. A binary (a NUL in it: a PAM
    module, a library) is not text the redaction reads; past SECRET_SCAN_S of a sweep, a text is not copied either."""
    if b"\0" in data:
        return False
    if _secret_left[0] <= 0:
        return True
    from arx.redact import scrub
    text = data.decode("utf-8", "replace")
    t0 = time.process_time()
    try:
        return scrub(text) != text
    except Exception:  # noqa: BLE001 - if it cannot be read through, it is not copied
        return True
    finally:
        _secret_left[0] -= time.process_time() - t0


def _key_fps(data: bytes | None) -> dict[str, str]:
    """fingerprint → key type, of an authorized_keys content."""
    if data is None:
        return {}
    from arx.modules import cfgsem
    parsed = cfgsem.authorized_keys(data.decode("utf-8", "replace"))
    return {e[2]: e[1] for e in (parsed.canon or ()) if len(e) >= 4 and e[0] == "key"}


def _unit_of_path(path: str) -> str:
    return os.path.basename(path)


def _tool_for(st: dict, t0: float, t1: float, match, privileged: bool = False) -> dict | None:
    """The command of a session that explains a write made on its behalf (systemctl through systemd, crontab, docker).
    `privileged` (systemctl): it has to have run as root and ended well; if its result is not known, it is said."""
    hits = [x for x in _mem(st, "tools") if t0 - 2 <= float(x["t"]) <= t1 + 2 and match(x)]
    if privileged:
        hits = [x for x in hits if x.get("euid") == 0]
    if not hits:
        return None
    x = dict(max(hits, key=lambda x: float(x["t"])))
    if privileged:
        from arx.modules import sessexec
        code = sessexec.exit_of(x.get("pid"), x.get("start"))
        if code is None:
            x.update(sure=WEAK, why=list(x.get("why") or []) + ["tool_unconfirmed"])
        elif code != 0:
            return None      # it failed: what changed was not this command
    return x


ARX_WHO = {"service": True, "user": "service:arx", "uid": 0, "runs_as": "root", "exe": "arx", "unit": "arx.service", "arx": True}
ARX_OWN_S = 3600.0
ARX_WRITES_FILE = statefile.lookup("actions-arx-writes.json")   # K3: what Arx itself wrote
_arx_did: dict = {}


ARX_WRITES_MAX = 512


def note_arx(path: str, now: float | None = None, sha: str | None = "?") -> None:
    """Arx itself moved or changed `path` (its response): the log says so instead of guessing, for that write only:
    what it left there (its SHA-256, or None if it took the file away, and the inode, owner and mode it left). A later
    change by someone else, whatever its time, is not Arx's. In a state file (K3): the command that reverted and the
    guardian that collects are two processes."""
    now = time.time() if now is None else now
    rec = {"t": now, "sha": sha}
    try:
        st = os.lstat(path)
        rec.update(ino=st.st_ino, mode=st.st_mode, uid=st.st_uid, gid=st.st_gid)
    except OSError:
        pass
    _arx_did[str(path)] = rec
    for p in [p for p, v in _arx_did.items() if now - float((v or {}).get("t") or 0) > ARX_OWN_S]:
        _arx_did.pop(p, None)
    try:
        with config.locked("actions-arx"):
            d = ARX_WRITES_FILE.read({})
            d = {k: v for k, v in (d.items() if isinstance(d, dict) else [])
                 if isinstance(v, dict) and now - float(v.get("t") or 0) <= ARX_OWN_S}
            d[str(path)] = rec
            if len(d) > ARX_WRITES_MAX:
                d = dict(sorted(d.items(), key=lambda kv: float(kv[1].get("t") or 0))[-ARX_WRITES_MAX:])
            ARX_WRITES_FILE.write(d, soft=True)
    except Exception as _err:  # noqa: BLE001 - the note is evidence of authorship, never a reason to fail the step
        vitals.swallowed("actionlog.note_arx", _err)


def _arx_note(path: str) -> dict:
    rec = _arx_did.get(path)
    if rec:
        return rec
    try:
        d = ARX_WRITES_FILE.read({})
    except Exception:  # noqa: BLE001
        return {}
    return (d.get(path) if isinstance(d, dict) and isinstance(d.get(path), dict) else None) or {}


def _arx_wrote(path: str, since: float, w: dict | None = None, after: dict | None = None) -> bool:
    rec = _arx_note(path)
    same = rec.get("sha") == "?" or rec.get("sha") == (after or {}).get("sha")
    for k in ("ino", "mode", "uid", "gid"):   # what it left, all of it: a chmod or a chown after is someone else's
        if same and k in rec and isinstance((after or {}).get(k), int) and (after or {})[k] != rec[k]:
            same = False
    if float(rec.get("t") or 0) >= since and same:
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
    if _arx_wrote(path, since, ws[-1] if ws else None, after):
        return dict(ARX_WHO), STRONG, ["arx_itself"], t_w
    unit = _unit_of_path(path)
    tool = None
    # what systemctl writes through systemd is a link (enable, disable, mask, link, add-wants) or a drop-in (edit,
    # revert): a unit file appearing or going is someone else's write
    via_systemd = bool((after or before or {}).get("link")) or ("/" + unit.rsplit(".", 1)[0] in path and ".d/" in path)
    if group in UNIT_GROUPS and via_systemd:
        tool = _tool_for(st, since, now, lambda x: x.get("tool") == "systemctl"
                         and any(u == unit or u + ".service" == unit or path.endswith("/" + u)
                                 for u in x.get("units") or []), privileged=True)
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
        return _no_login_who(st, path, w, since, now, t_w)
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


_CTR_CGROUP = re.compile(r"(?:docker-|/docker/|libpod-|crio-|cri-containerd-|/containerd/|nerdctl-)")


def _no_login_who(st: dict, path: str, w: dict, since: float, now: float, t_w: float
                  ) -> tuple[dict, str, list, float]:
    """A write with no login session: a container (docker writes as root on behalf of whoever talked to its socket),
    a unit that systemd-run launched for a session, or a service. Never strong: the kernel does not say on whose
    behalf. A container command that binds a folder holding `path`, or the systemd-run that names the unit, names the
    object; otherwise the closeness of a container command counts only if the writer is in a container."""
    uid, pid, exe = _aid(w.get("uid")), _aid(w.get("pid")), w.get("exe")
    ctrs = [x for x in _mem(st, "tools") if x.get("tool") == "ctr" and since - 600 <= float(x["t"]) <= now + 2]
    bound = [x for x in ctrs if any(path == m or path.startswith(m.rstrip("/") + "/") for m in x.get("mounts") or [])]
    if bound:
        x = max(bound, key=lambda x: float(x["t"]))
        return x["who"], WEAK, ["names_object", "via_container"], t_w
    cg = str(w.get("cg") or "")      # read by sensors as the record came, if the pid still ran that program
    if ctrs and _CTR_CGROUP.search(cg):
        x = max(ctrs, key=lambda x: float(x["t"]))
        return x["who"], WEAK, ["near_command", "via_container"], t_w
    unit = cg.rstrip("/").rsplit("/", 1)[-1] if cg.endswith((".service", ".scope")) else None
    runs = [x for x in _mem(st, "tools") if x.get("tool") == "systemd-run" and since - 600 <= float(x["t"]) <= now + 2]
    named = [x for x in runs if unit and x.get("unit") and unit in (x["unit"], x["unit"] + ".service")]
    if named:
        x = max(named, key=lambda x: float(x["t"]))
        return x["who"], WEAK, ["names_object", "via_service"], t_w
    if runs and unit and unit.startswith(("run-u", "run-r", "run-p")):
        x = max(runs, key=lambda x: float(x["t"]))
        return x["who"], WEAK, ["near_command", "via_service"], t_w
    return who_service(uid, pid=pid, exe=exe, unit=unit), WEAK, ["kernel_service", "no_login"], t_w


def _file_actions(path: str, group: str, before: dict | None, after: dict | None, bdata: bytes | None,
                  adata: bytes | None) -> list[tuple[str, dict, dict | None]]:
    """(what, object, undo) of one file change, by what the file is."""
    obj = {"path": path, "group": group, "sha256_before": (before or {}).get("sha"),
           "sha256_after": (after or {}).get("sha"), "dev": (after or before or {}).get("dev"),
           "ino": (after or before or {}).get("ino")}
    if after is not None and "link" in after and after.get("link") is not None:
        obj["link"] = after["link"]
    restore = {"op": "restore", "path": path, "sha256": obj["sha256_before"],
               "blob": (before or {}).get("blob"),   # and the owner and mode it had (K4)
               **{k: before.get(k) for k in ("mode", "uid", "gid") if type(before.get(k)) is int}} \
        if before is not None else \
        {"op": "quarantine", "path": path, "sha256": obj["sha256_after"]}
    remove_new = {"op": "restore", "path": path, "sha256": obj["sha256_before"], "blob": (before or {}).get("blob")}
    created, deleted = before is None, after is None
    if (after or {}).get("secret") or (before or {}).get("secret"):
        obj["secret"] = True      # the vault has only its hash
    if group in KEY_GROUPS:
        b = (before or {}).get("fps") if isinstance((before or {}).get("fps"), dict) else _key_fps(bdata)
        a = _key_fps(adata)
        out = [("ssh_key_add", {**obj, "fingerprint": fp, "type": a[fp]},
                {"op": "remove_key", "path": path, "fingerprint": fp, "blob": (after or {}).get("blob")})
               for fp in sorted(set(a) - set(b))]
        out += [("ssh_key_remove", {**obj, "fingerprint": fp, "type": b[fp]},
                 {"op": "add_key", "path": path, "fingerprint": fp, "blob": (before or {}).get("blob")})
                for fp in sorted(set(b) - set(a))]
        if out or ((bdata is not None or isinstance((before or {}).get("fps"), dict)) and adata is not None):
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


# 0.1.3: (snapshot, what is noted of its files, when) of the last comparison that ended. `integrity.snapshot` gives the
# same dictionary while no file changed, and the state is read again (another dictionary) if anybody else wrote it.
FILES_AGAIN_S = 270.0
_files_done: list = [None]


def _from_files(st: dict, now: float, out: list, now_files: dict | None = None, own: dict | None = None) -> None:
    now_files = _now_files() if now_files is None else now_files
    seen: dict = st.setdefault("files", {})
    init = bool(st.get("files_init"))
    was, _files_done[0] = _files_done[0], None
    if init and was is not None and was[0] is now_files and was[1] is seen and 0 <= time.monotonic() - was[2] < FILES_AGAIN_S:
        _files_done[0] = was        # the snapshot and what was noted from it are the ones already compared
        return
    own = _own() if own is None else own
    for path in sorted(set(seen) | set(now_files)):
        s = now_files.get(path)
        b = seen.get(path)
        group = (s or b or {}).get("g") or "?"
        if group in SKIP_GROUPS and init:
            if s is not None and (b is None or any(b.get(k) != s.get(k) for k in _SAME)):
                seen[path] = {**_seen_of(s, path), "t": now}   # (igual que estaba: el estado no cambia por mirarlo)
            continue
        if b is not None and s is not None and all(b.get(k) == s.get(k) for k in _SAME):
            continue
        if s is not None and path in own and own[path] == (f"link:{s.get('link')}" if "link" in s else s.get("sha")):
            seen[path] = {**_seen_of(s, path), "t": now, "blob": None}   # Arx's own file, as Arx wrote it
            continue
        a = _seen_of(s, path) if s is not None else None
        adata = _content(path) if a is not None and a.get("sha") else None
        if a is not None:
            secret = adata is not None and has_secret(adata)
            a["blob"] = keep_blob(adata) if adata is not None and not secret else None
            if secret:
                a["secret"] = True
            if group in KEY_GROUPS:
                a["fps"] = _key_fps(adata) if adata is not None else None
            a["t"] = now
        if not init:
            seen[path] = a
            continue
        bdata = blob((b or {}).get("blob"))
        who, sure, why, t = _file_who(st, path, b, a, group, now)
        if group in TASK_GROUPS and ("/crontabs/" in path or path.startswith("/var/spool/cron/")):
            st.setdefault("cron_by", {})[os.path.basename(path)] = {"user": who.get("user"), "at": iso(t),
                                                                    "certainty": sure}
        for what, obj, undo in _file_actions(path, group, b, a, bdata, adata):
            out.append(action(what, who, obj, t, sure, why, undo, src="files", now=now))
        if a is None:
            seen.pop(path, None)
        else:
            seen[path] = a
    st["files_init"] = True
    _files_done[0] = (now_files, seen, time.monotonic())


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
        return x["who"], x.get("sure", STRONG), x["why"] + ["names_object"], float(x["t"])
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
        sha, same, _ident, _skip = _sha_of(r["path"], r.get("dev"), r.get("ino"))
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


# ── what never gets lost, and what an account cannot use to push others out ─────────────────────────────────────
# Only one kind of line is rationed: a program an account WITHOUT privileges runs from where anyone can drop one
# (/tmp, /var/tmp, /dev/shm…). Everything done as root (also through sudo), and whatever gives access or stays (keys,
# tasks, units, ports, containers, accounts, packages, sensitive files) is always written, each line. The rationed
# kind goes first per session and folder in a sweep (past BURST_MAX, one line with the count and the distinct paths
# and SHA-256s, bounded) and then per account and day (past LOW_DAY_MAX, the same, once an hour). So a flood pushes
# nobody else's lines out and hides nothing of value of its own.
LOW = frozenset({"exec_file"})
BURST_MAX = 20          # rationed lines of one session and folder in a sweep before they go into one line
LOW_DAY_MAX = 200       # rationed lines per account and day
MANY_KEEP = 20          # distinct paths and SHA-256s a «many» line keeps
FLOOD_NOTE_S = 86400.0


def _acct(a: dict) -> str:
    return str((a.get("who") or {}).get("user") or "?")


def _folder(a: dict) -> str:
    o = a.get("object") or {}
    p = str(o.get("path") or o.get("exe") or "")
    return os.path.dirname(p) if p else str(o.get("tool") or o.get("port") or "?")


def rationable(a: dict) -> bool:
    """A program run by an account without privileges (its effective uid known and not root's) from a folder where
    anyone can drop one: the only kind of line a flood can be made of."""
    from arx.modules import sessexec
    w = a.get("who") or {}
    path = str((a.get("object") or {}).get("path") or "")
    return a.get("what") in LOW and not w.get("service") and type(w.get("euid")) is int and w["euid"] != 0 \
        and path.startswith(sessexec.DROP_ZONES)


def _ident(a: dict) -> tuple[str, str]:
    o = a.get("object") or {}
    return str(o.get("sha256") or ""), str(o.get("path") or "")


class _Sample:
    """What a «many» line keeps of what it counts: the first and the last distinct programs (by SHA-256, with a path),
    and how many distinct ones there were. Decoys go before what matters: the last ones stay."""
    def __init__(self, d: dict | None = None):
        d = d or {}
        self.first = [tuple(x) for x in d.get("first") or []]
        self.last = [tuple(x) for x in d.get("last") or []]
        self.seen = set(d.get("seen") or [])
        self.n = int(d.get("n") or 0)

    def add(self, a: dict) -> None:
        self.n += 1
        sha, path = _ident(a)
        key = sha or path
        if key in self.seen:
            return
        if len(self.seen) < 10000:
            self.seen.add(key)
        if len(self.first) < MANY_KEEP // 2:
            self.first.append((sha, path))
            return
        self.last = (self.last + [(sha, path)])[-(MANY_KEEP // 2):]

    def dump(self) -> dict:
        return {"first": [list(x) for x in self.first], "last": [list(x) for x in self.last],
                "seen": sorted(self.seen)[:10000], "n": self.n}


def _many(acct: str, who: dict, what: str, folder: str, sample: _Sample, first: dict, now: float, why: str) -> dict:
    keep = sample.first + [x for x in sample.last if x not in sample.first]
    return action("many", dict(who), {"of": what, "folder": folder, "n": sample.n, "distinct": len(sample.seen),
                                      "paths": [p for _s, p in keep], "sha256": [s for s, _p in keep if s],
                                      "why": why},
                  float((first.get("when") or {}).get("t") or now), first.get("certainty") or WEAK,
                  list(first.get("why") or []), None, src="ration", now=now)


def _root_at(acts: list) -> dict:
    """{(account, session): when it first went to root in these lines}: an action of that session as euid 0 (a root
    with no session, a service, does not count)."""
    out: dict = {}
    for a in acts:
        w = a.get("who") or {}
        if w.get("euid") == 0 and w.get("ses") is not None and a.get("what") not in ("many",):
            k = (_acct(a), w.get("ses"))
            t = float((a.get("when") or {}).get("t") or 0)
            out[k] = min(out.get(k, t), t)
    return out


BEFORE_ROOT_S = 3600.0
BEFORE_ROOT_KEEP = 64       # distinct programs of each session kept for when its account goes to root
BEFORE_ROOT_SESSIONS = 256  # sessions held at once (the oldest go first)


def _prog_key(a: dict) -> str:
    sha, path = _ident(a)
    return sha or path


def _distinct_last(acts: list, n: int) -> list:
    """The last `n` distinct programs (by SHA-256, or path) of these lines, in order."""
    out, seen = [], set()
    for a in reversed(acts):
        k = _prog_key(a)
        if k in seen:
            continue
        seen.add(k)
        out.append(a)
        if len(out) >= n:
            break
    return list(reversed(out))


def _ration(st: dict, acts: list, now: float) -> tuple[list, list]:
    """(the lines to write, the accounts that flooded today). Only `rationable` lines are counted, and never the last
    BEFORE_ROOT_KEEP distinct programs each session of an account ran before that account went to root, in that
    session or in another one (the shape of a local exploit, with its decoys before and after): those are always
    written, also when root comes in a later sweep."""
    out, bursts = [], {}
    roots = _root_at(acts)
    acct_root: dict = {}
    for (acct, _ses), t_root in roots.items():
        acct_root[acct] = min(acct_root.get(acct, t_root), t_root)
    held = st.setdefault("before_root", {})        # (account|ses) → its last distinct rationed programs, while it matters
    for k in [k for k, v in held.items() if now - float(v.get("t") or 0) > BEFORE_ROOT_S]:
        held.pop(k, None)
    for k in sorted(held):
        acct = k.rpartition("|")[0]
        if acct not in acct_root:
            continue
        h = held.pop(k)
        items = h.get("items") or ([h["a"]] if h.get("a") else [])
        for a in items:   # rationed in an earlier sweep, before its account went to root
            if float((a.get("when") or {}).get("t") or 0) <= acct_root[acct]:
                a = dict(a)
                a["why"] = list(dict.fromkeys([*(a.get("why") or []), "before_root"]))
                out.append(a)
    before: dict = {}
    for a in acts:
        if not rationable(a):
            continue
        acct = _acct(a)
        t = float((a.get("when") or {}).get("t") or 0)
        if acct in acct_root and t <= acct_root[acct]:
            before.setdefault((acct, (a.get("who") or {}).get("ses")), []).append(a)
    exempt = {id(a) for lst in before.values() for a in _distinct_last(lst, BEFORE_ROOT_KEEP)}
    for a in acts:
        if id(a) in exempt:
            a["why"] = list(dict.fromkeys([*(a.get("why") or []), "before_root"]))
            out.append(a)
        elif rationable(a):
            key = (_acct(a), (a.get("who") or {}).get("ses"), _folder(a), a.get("what"))
            bursts.setdefault(key, []).append(a)
        else:
            out.append(a)
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    q = st.setdefault("quota", {})
    if q.get("day") != day:
        q.clear()
        q["day"] = day
    used = q.setdefault("used", {})
    over = st.setdefault("quota_over", {})
    flooded: list = []

    def hold(a: dict) -> None:
        """A rationed program, kept with the last distinct ones of its session for if its account goes to root."""
        w = a.get("who") or {}
        if w.get("ses") is None:
            return
        k = f"{_acct(a)}|{w['ses']}"
        h = held.setdefault(k, {"t": 0.0, "items": []})
        items = [x for x in (h.get("items") or ([h["a"]] if h.get("a") else [])) if _prog_key(x) != _prog_key(a)]
        h.pop("a", None)
        h["items"] = (items + [a])[-BEFORE_ROOT_KEEP:]
        h["t"] = max(float(h.get("t") or 0), float((a.get("when") or {}).get("t") or now))
        while len(held) > BEFORE_ROOT_SESSIONS:
            held.pop(min(held, key=lambda x: float(held[x].get("t") or 0)), None)

    for (acct, _ses, folder, what), group in bursts.items():
        keep = group[:BURST_MAX]
        rest = group[BURST_MAX:]
        if rest:
            sample = _Sample()
            for a in rest:
                sample.add(a)
            out.append(_many(acct, keep[0].get("who") or {}, what, folder, sample, rest[0], now, "burst"))
            for a in rest:
                hold(a)
        for a in keep:
            k = f"low|{acct}"
            if int(used.get(k, 0)) < LOW_DAY_MAX:
                used[k] = int(used.get(k, 0)) + 1
                out.append(a)
                continue
            o = over.setdefault(k, {"since": now, "who": a.get("who") or {}, "first": a, "what": what,
                                    "folder": folder})
            sample = _Sample(o.get("sample"))
            sample.add(a)
            o["sample"] = sample.dump()
            hold(a)
            if acct not in flooded:
                flooded.append(acct)
    for k, o in list(over.items()):   # once an hour: one line per account with what went past its quota
        sample = _Sample(o.get("sample"))
        if sample.n and now - float(o.get("since") or now) >= 3600:
            out.append(_many(k.partition("|")[2], o["who"], o["what"], o["folder"], sample, o["first"], now, "quota"))
            over.pop(k, None)
    return out, flooded


def _flood_findings(st: dict, flooded: list, now: float) -> list[dict]:
    seen = st.setdefault("flood_told", {})
    out = []
    for acct in flooded:
        if now - float(seen.get(acct) or 0) < FLOOD_NOTE_S:
            continue
        seen[acct] = now
        out.append({"sev": "med", "kind": "actions_flood", "fp_key": f"actions_flood|{acct}|{int(now // 86400)}",
                    "detail": tr("account {user} went past its daily quota in the action log ({n} programs run from "
                                 "where anyone can drop one): Arx keeps counting the rest, with their paths, in one "
                                 "line per hour; what others do is never pushed out", user=acct, n=LOW_DAY_MAX),
                    "why": tr("a flood of small actions is how someone tries to push the record of an intrusion out"),
                    "target": {"user": acct}})
    return out


def _lost_lines(st: dict, now: float) -> list[dict]:
    """What the sources could not keep since the last sweep, sealed with its count and the account when known:
    auditd's queues (by kind and loginuid), the session exec queues (by loginuid), and what the kernel's audit lost
    (its counter: no account to say)."""
    from arx.modules import sensors, sessexec
    lost: list[dict] = []
    try:
        for (what, auid), n in sorted(sensors.take_action_lost().items(), key=lambda kv: str(kv[0])):
            if n:
                lost.append({"source": "auditd", "what": what, "user": user_name(_aid(auid)), "n": int(n)})
    except Exception:  # noqa: BLE001
        pass
    for luid, n in sorted(sessexec.take_dropped().items(), key=lambda kv: str(kv[0])):
        if n:
            lost.append({"source": "sessions", "what": "exec", "user": user_name(luid) if luid is not None else None,
                         "n": int(n)})
    try:
        from arx.modules import auditnl
        k = (auditnl.status() or {}).get("lost")
    except Exception:  # noqa: BLE001
        k = None
    if isinstance(k, int):
        prev = st.get("kernel_lost")
        if isinstance(prev, int) and k > prev:
            lost.append({"source": "kernel_audit", "what": "any", "user": None, "n": k - prev})
        st["kernel_lost"] = k
    return [{"kind": "actions_lost", "when": when(now), "lost": lost}] if lost else []


_process_started = [True]
LAST_SWEEP_EVERY_S = 300.0


def _gap_lines(st: dict, now: float, enabled: bool) -> list[dict]:
    """A sealed mark where the record has a hole: the guard started again (what was in memory between the last sweep
    and now), or the log was turned off and on."""
    out = []
    if _process_started[0] and st.get("last_sweep"):
        out.append({"kind": "actions_gap", "when": when(now), "why": "restart", "from": iso(st.get("last_sweep"))})
    _process_started[0] = False
    if st.get("disabled_at") and enabled:
        out.append({"kind": "actions_gap", "when": when(now), "why": "disabled", "from": iso(st.get("disabled_at"))})
        st.pop("disabled_at", None)
    return out


def collect(cfg: dict | None = None, now: float | None = None, notify_send=None) -> list[dict]:
    """One sweep of the guard: what happened since the last one, attributed, sealed and written. The anchor and the
    reminders go to the incident log from here; what is returned is a finding (the log was tampered with, or an
    account floods)."""
    cfg = config.load_config() if cfg is None else cfg
    s = settings(cfg)
    from arx.modules import sessexec
    sessexec.ENABLED[0] = s["enabled"]
    now = time.time() if now is None else now
    if not s["enabled"]:
        st = load_state()
        if st.get("files_init") and not st.get("disabled_at"):
            st["disabled_at"] = now     # the hole starts here: it is sealed when the log is turned on again
            try:
                append([{"kind": "actions_gap", "when": when(now), "why": "turned_off"}], now)
            except OSError:
                pass
            _save_state(st)
        return []
    st = load_state()
    st.setdefault("started", now)
    acts: list[dict] = []
    _exec_seen_prune(now)
    _hash_left[0] = HASH_BUDGET
    _hash_user_left[0] = int(HASH_BUDGET * (1 - HASH_ROOT_SHARE))
    _secret_left[0] = SECRET_SCAN_S
    for fn in (_from_execs, _from_audit, _from_dpkg, _from_files, _from_accounts, _from_ports, _from_containers,
               _from_webroots):
        try:
            fn(st, now, acts)
        except Exception as _err:  # noqa: BLE001 - one source failing never stops the others
            from arx.modules import vitals
            vitals.swallowed(f"actionlog.{fn.__name__}", _err)
    _downgrade(st, acts, now)
    _windows(st, acts, now)
    try:   # 0.1.3 (B49): what is usual in each account; before coalescing, so every action counts at its hour
        from arx.modules import accthabits
        accthabits.observe(acts, st, now)
    except Exception as _err:  # noqa: BLE001 - the log is written with or without it
        from arx.modules import vitals
        vitals.swallowed("accthabits.observe", _err)
    acts = _coalesce(st, acts, now)
    acts.sort(key=lambda a: float((a.get("when") or {}).get("t") or now))
    acts, flooded = _ration(st, acts, now)
    marks = _gap_lines(st, now, True) + _lost_lines(st, now)
    findings: list[dict] = _flood_findings(st, flooded, now)
    batch = list(st.pop("pending", None) or []) + marks + acts
    if batch:
        try:
            _index(st, append(batch, now))
        except OSError as e:
            # a full disk or a lock that did not come: what was collected waits in the state for the next sweep, in
            # order; past PENDING_MAX the low-value lines go first, and what goes is counted in a sealed line
            keep = [b for b in batch if not rationable(b)]
            low = [b for b in batch if rationable(b)]
            room = max(0, PENDING_MAX - len(keep))
            st["pending"] = keep[-PENDING_MAX:] + low[:room]
            by: dict = {}
            for cls, gone in (("high", keep[:-PENDING_MAX] if len(keep) > PENDING_MAX else []), ("low", low[room:])):
                for g in gone:
                    by[(cls, _acct(g))] = by.get((cls, _acct(g)), 0) + 1
            if by:
                st["pending"].append({"kind": "actions_lost", "when": when(now), "lost": [
                    {"source": "disk_full", "what": c, "user": u, "n": n} for (c, u), n in sorted(by.items())]})
            from arx.modules import vitals
            vitals.swallowed("actionlog.collect.append", e)
    if not 0 <= now - float(st.get("last_sweep") or 0) < LAST_SWEEP_EVERY_S:
        st["last_sweep"] = now      # where a hole would start if the guard stopped: early rather than late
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
        not 0 <= now - float(a.get("at") or 0) < ANCHOR_EVERY_S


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
    "service_run": lambda o: tr("ran with systemd-run (unit {unit}, as {user}): {command}", unit=_o(o, "unit"),
                                user=_o(o, "runs_as"), command=_o(o, "command")),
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
    "ssh_out": lambda o: tr("went with ssh to many different machines") if o.get("host") == "*" else
    tr("went with ssh to {host}", host=_o(o, "host")),
    "su": lambda o: tr("switched to {account} with su", account=_o(o, "account")),
    "container_start": lambda o: tr("started the container {container} ({image})", container=_o(o, "container"),
                                    image=_o(o, "image")),
    "container_cmd": lambda o: tr("ran {tool} {verb}", tool=_o(o, "tool"), verb=_o(o, "verb")),
    "many": lambda o: tr("{n} more of the same kind ({of}) in {folder}, counted in one line: {why}", n=_o(o, "n"),
                         of=_o(o, "of"), folder=_o(o, "folder"),
                         why=tr("past its daily quota") if o.get("why") == "quota" else tr("in one burst")),
    "loginuid_change": lambda o: tr("changed the login identity of process {pid} from {before} to {after}",
                                    pid=_o(o, "pid"), before=_o(o, "from"), after=_o(o, "to")),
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
        return tr("the service {exe} (uid {uid}), no login session",
                  exe=printable(str(who.get("unit") or who.get("exe") or "?")), uid=who.get("uid"))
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


def used_bytes() -> int:
    """What the log takes on the disk now (closed days and the live file)."""
    st = load_chain()
    return sum(int(k.get("bytes") or 0) for k in _kept(st))


def _rec(entry: dict) -> None:
    try:
        from arx.modules import response
        response.record(entry)
    except Exception as _err:  # noqa: BLE001 - the incident log is a second copy: the chain already has it
        from arx.modules import vitals
        vitals.swallowed("actionlog._rec", _err)


def _send(text: str, cfg: dict, notify_send=None, offers: list[dict] | None = None) -> None:
    try:
        if notify_send is not None:
            notify_send(text)
            return
        from arx import notify
        notify.send(text, cfg, actions=offers)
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
    # 0.1.3 (F5): in the chat, keeping it longer (configure, with the code) and how to export or mail it on the server
    offers = [{"action": "keep_longer", "ref": str(min(RETENTION_MAX, int(stt["days"]) + 30)), "detail": text[:200]}]
    if stt["expired"]:
        offers += [{"action": "expired_how", "ref": "export", "detail": text[:200]},
                   {"action": "expired_how", "ref": "mail", "detail": text[:200]}]
    _send(text, cfg, notify_send, offers)
    kind = "actions_expired" if stt["expired"] else "actions_retention"
    _rec({"kind": kind, "sev": "info", "detail": text, "fp_key": f"{kind}|{int(now // 86400)}",
          "days": stt["days"], "expired": [k["name"] for k in stt["expired"]][:50]})
    return []


CAP_WARN = 0.8       # at this share of the size cap, the administrator is told, with time to act
CAP_REARM = 0.7      # below this, a later approach to the cap is told again


def _flooders(objs: list[dict]) -> set:
    """The accounts that went past their quota in a day (their «many» lines say so)."""
    return {_acct(o) for o in objs if o.get("kind") == "action" and o.get("what") == "many"
            and (o.get("object") or {}).get("why") == "quota"}


def _compact(seg: dict, stage: str, now: float, sizes: dict | None = None) -> dict | None:
    """Take low-value lines out of a closed day (stage «flood»: those of the accounts that went past their quota that
    day; «low»: those of every account), keeping its first line, every line that is not an action and everything of
    high value. The day keeps its name; a sealed line of the chain and an incident say which lines went (how many of
    each kind and account) and the SHA-256 before and after, so verify still walks it. None if nothing goes."""
    path = config.state_dir() / str(seg["name"])
    if sizes is None:
        stt = status(None, now)
        sizes = {"total": int(stt["bytes"]), "cap": int(stt["max_bytes"])}
    with config.locked(LOCK):
        st = load_chain()
        cur = next((x for x in st.get("segs") or [] if x.get("name") == seg["name"]), None)
        if cur is None:
            return None
        try:
            with open(path, "rb") as f:
                raws = f.read().split(b"\n")
        except OSError:
            return None
        data0 = b"\n".join(raws)
        if hashlib.sha256(data0).hexdigest() != cur.get("sha256"):
            return None          # changed outside Arx: left as it is, for verify to tell
        objs = [logchain.parse(r) if r else None for r in raws]
        flood = _flooders([o for o in objs if o]) if stage == "flood" else None
        kept, counts, first = [], {}, True
        for raw, obj in zip(raws, objs):
            if not raw:
                continue
            drop = (not first and obj is not None and obj.get("kind") == "action" and rationable(obj)
                    and (flood is None or _acct(obj) in flood))
            first = False
            if drop:
                k = f"{obj.get('what')}|{_acct(obj)}"
                counts[k] = counts.get(k, 0) + 1
                continue
            kept.append(raw + b"\n")
        if not counts:
            return None
        data = b"".join(kept)
        config.write_file(path, data)
        after = hashlib.sha256(data).hexdigest()
        info = {"name": cur["name"], "before": cur.get("sha256"), "sha256": after, **sizes,
                "orig": cur.get("orig") or cur.get("sha256"), "head": cur.get("head"), "last": cur.get("last"),
                "bytes_before": len(data0), "bytes": len(data), "dropped": counts, "stage": stage}
        cur["orig"] = info["orig"]
        cur["sha256"], cur["bytes"] = after, len(data)
        cur["compacted"] = int(cur.get("compacted") or 0) + 1
        config.write_json(_chain_path(), st)
        append([{"kind": "actions_compacted", "when": when(now), "why": "size_cap", "segments": [info]}], now)
    _rec({"kind": "actions_compacted", "sev": "med", "chain": st.get("id"),
          "fp_key": f"actions_compacted|{info['name']}|{after[:16]}",
          "detail": tr("account action log: {n} low-value line(s) taken out of {name} by the size cap",
                       n=sum(counts.values()), name=info["name"]),
          "segments": [{k: info.get(k) for k in ("name", "before", "sha256", "orig", "head", "last", "bytes")}],
          "how": "size_cap"})
    return info


def _cap(stt: dict, now: float, cfg: dict | None = None, notify_send=None, r: dict | None = None) -> bool:
    """The size cap protects the disk, never silently and never with what matters: at CAP_WARN of it the
    administrator is told, with time to act. Past it, first the low-value lines (program runs, ports, container
    commands) of whoever went past its quota go, then those of every account, oldest day first; then the days that
    reached their retention. What has high value and has not reached its retention never goes: past the cap with only
    that, the administrator is told once a day. Each step is recorded in the chain and in the incident log. True if
    the reminder state changed."""
    r = {} if r is None else r
    if stt["bytes"] < CAP_REARM * stt["max_bytes"]:      # the recorded cap only raises it: nothing in it would change this
        return r.pop("cap_warned", None) is not None
    # a cap lowered by hand in config.json (not through arx config) takes nothing out: the one that counts is the last
    # that went through Arx's configuration, if it is higher
    total, cap = stt["bytes"], max(stt["max_bytes"], recorded_cap(now))
    changed = False
    st = load_chain()
    segs = list(st.get("segs") or [])
    if total >= CAP_WARN * cap and not r.get("cap_warned") and segs:
        text = tr("Arx · account action log: it takes {mb} MiB of its cap of {cap} MiB ({pct} %). Past the cap, the "
                  "programs accounts without privileges ran from where anyone can drop one go first (those of whoever "
                  "floods before anyone else's), then the days that reached their retention; the rest stays until its "
                  "retention. To keep everything: raise the cap (arx config set actions.max_mb N) or take out what "
                  "expired (arx users expired).",
                  mb=round(total / (1 << 20), 1), cap=cap >> 20, pct=int(100 * total / cap))
        _send(text, cfg or {}, notify_send)
        _rec({"kind": "actions_size_warning", "sev": "med", "detail": text,
              "fp_key": f"actions_size_warning|{int(now // 86400)}", "bytes": total, "max_bytes": cap})
        r["cap_warned"] = now
        changed = True
    elif total < CAP_REARM * cap and r.pop("cap_warned", None) is not None:
        changed = True
    if total <= cap:
        return changed
    lines = 0
    for stage in ("flood", "low"):
        for sg in segs:
            if total <= cap:
                break
            got = _compact(sg, stage, now, {"total": int(total), "cap": int(cap)})
            if got:
                total -= got["bytes_before"] - got["bytes"]
                lines += sum(got["dropped"].values())
    victims = []
    if total > cap:
        for sg in list(load_chain().get("segs") or []):
            # on its own, a day goes only when it reached its days by both clocks: a jump of the wall clock takes nothing
            if total <= cap or obstime.elapsed_for(sg.get("o"), now - float(sg.get("t1") or now)) <= stt["days"] * 86400:
                break
            victims.append(sg)
            total -= int(sg.get("bytes") or 0)
        if victims:
            remove(victims, "size_cap", by="arx", now=now)
    if lines or victims:
        text = tr("Arx · account action log: it reached its size cap of {cap} MiB. It took out {lines} line(s) of "
                  "programs run without privileges from where anyone can drop one, and {n} day(s) that had reached "
                  "their {d} days of retention; the rest stays. Which lines and days they were stays in the chain. To "
                  "avoid it: arx config set actions.max_mb N", cap=cap >> 20, lines=lines, n=len(victims),
                  d=stt["days"])
        _send(text, cfg or {}, notify_send)
        r.pop("cap_warned", None)
        changed = True
    if total > cap and now - float(r.get("cap_over") or 0) >= 86400:
        text = tr("Arx · account action log: it takes {mb} MiB, past its cap of {cap} MiB, with only lines of high "
                  "value that have not reached their {d} days of retention. Arx keeps them (they never go on their "
                  "own). Raise the cap (arx config set actions.max_mb N) or shorten the retention (arx users "
                  "retention --days N).", mb=round(total / (1 << 20), 1), cap=cap >> 20, d=stt["days"])
        _send(text, cfg or {}, notify_send)
        _rec({"kind": "actions_size_warning", "sev": "med", "detail": text,
              "fp_key": f"actions_size_over|{int(now // 86400)}", "bytes": total, "max_bytes": cap})
        r["cap_over"] = now
        changed = True
    return changed


def _grant_checked(grant: str | None, by: str) -> bool:
    """Did the gate check, now, an authorization of the Arx account `by` (its key and its code) for this? Without a
    gate that answers, or without that pass, no."""
    if not grant:
        return False
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "grant_check", "grant": grant, "perm": "configure"}) or {}
    except Exception:  # noqa: BLE001
        return False
    return bool(r.get("ok")) and r.get("account") == by


def remove(segs: list[dict], how: str, to: str | None = None, by: str = "root", now: float | None = None,
           grant: str | None = None) -> dict:
    """Remove closed days from the log: the files go, and a sealed line (and an incident) says which ones, with their
    lines, size and SHA-256, how (deleted, exported to…, mailed to…, size cap), who decided, and the size of the log
    and its cap at that moment (a «size cap» under the cap is no size cap: verify says so). Deleting, exporting or
    mailing without an authorization of an Arx account the gate checked is a high incident."""
    now = time.time() if now is None else now
    names = {s["name"] for s in segs}
    gone = []
    stt = status(None, now)
    sizes = {"total": int(stt["bytes"]), "cap": int(stt["max_bytes"])}
    checked = how != "size_cap" and _grant_checked(grant, by)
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
                treeops.remove(path, missing_ok=False)
            except FileNotFoundError:
                info["missing"] = True
            gone.append(info)
        st["segs"] = keep
        st["removed"] = ((st.get("removed") or []) + gone)[-REMOVED_KEEP:]
        config.write_json(_chain_path(), st)
        lined = True
        if gone:   # [] con algo que escribir: la cadena o su llave no se pudieron leer (append); queda en el incidente
            lined = append([{"kind": "actions_removed", "when": when(now), "how": how, "by": by, **sizes,
                     **({"checked": checked} if how != "size_cap" else {}),
                     **({"to": to} if to else {}), "segments": gone}], now) != []
    if gone:
        unchecked = how != "size_cap" and not checked
        _rec({"kind": "actions_removed", "sev": "high" if unchecked else "med" if how == "size_cap" else "info",
              "chain": st.get("id"),
              "fp_key": "actions_removed|" + ",".join(sorted(g["name"] for g in gone))[:300],
              "detail": tr("account action log: {n} day(s) removed ({how})", n=len(gone), how=how) +
              ("; " + tr("without an authorization of an Arx account checked by the gate") if unchecked else "") +
              ("" if lined else "; " + tr("its line could not be written in the action log")),
              **({} if lined else {"unlined": True}),
              "segments": [{k: g.get(k) for k in ("name", "first", "last", "sha256", "bytes")} for g in gone],
              "how": how, "by": by, **sizes})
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


def keep_action(days: int) -> str:
    """The action an account authorizes to keep the log that many days (the same as with `arx config set`)."""
    return f"config set {RETENTION_KEY} {int(days)}"


def keep_longer(days: int, by: str) -> tuple[bool, str]:
    """«Keep it longer», from a channel, with the code of its account already checked for this and nothing else: only
    upwards (an old button never shortens what was set after it)."""
    from arx.modules import config_cli
    now = settings()["retention_days"]
    if days <= now:
        return False, tr("The account action log is kept {n} days already: nothing was changed.", n=now)
    return config_cli.change(RETENTION_KEY, str(days), by=by, word_ok=lambda: True)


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
    from arx import accounts
    grant = (getattr(accounts, "_GATE", None) or {}).get("grant")   # the pass the gate gave this authorization
    if choice == "delete":
        remove(segs, "delete", by=by, grant=grant)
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
            os.fsync(fd)          # on the disk before the days go: a power cut loses neither
        finally:
            os.close(fd)
        _fsync_dir(os.path.dirname(path))
        remove(segs, "export", to=path, by=by, grant=grant)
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
    if str((mail_sink(cfg) or {}).get("security") or "starttls") == "none":
        print(tr("⚠ Arx's mail server is set without encryption (security none): Arx hands the log to the relay on "
                 "this server in clear, and cannot know whether the relay sends it on with TLS."))
        try:
            yes = ask(tr("  Send it like that? (yes/no) ")).strip().lower()
        except EOFError:
            yes = ""
        if yes not in ("yes", "y", "si", "sí", "s"):
            print(tr("Nothing was sent or removed."))
            return 1
    try:
        mail(segs, to, cfg, sender=sender)
    except Exception as e:  # noqa: BLE001 - the server refused: nothing is removed
        from arx.redact import printable, scrub
        print(tr("⚠ The mail could not be sent ({err}): nothing was removed.", err=printable(scrub(str(e)))[:200]))
        return 1
    remove(segs, "mail", to=to, by=by, grant=grant)
    print(tr("✓ Sent to {to} and removed from the log.", to=to))
    return 0


def _fsync_dir(d: str) -> None:
    try:
        fd = os.open(d or ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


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


# ── 0.1.3 (demo): what an account did, in the chat ───────────────────────────
# the chat says kinds and counts, never paths, keys or addresses (the same rule as /contain): the detail stays on the
# server (arx users actions <account>)
CHAT_KINDS = (("package_", N_("packages")), ("exec_file", N_("programs no package installed, run")),
              ("file_", N_("sensitive files")), ("task_", N_("scheduled tasks")), ("service_", N_("units")),
              ("ssh_key_", N_("SSH keys")), ("port_", N_("ports opened")), ("account_", N_("accounts")),
              ("loginuid_", N_("accounts")), ("group_", N_("group memberships")),
              ("password_", N_("passwords")), ("sudo_change", N_("sudo rules")), ("sudo", N_("commands as root")),
              ("su", N_("commands as root")), ("container_", N_("containers")),
              ("ssh_out", N_("machines it went to with ssh")),
              ("many", N_("actions counted without detail")))
CHAT_DAYS = 7


def _chat_kind(what: str) -> str:
    for prefix, label in CHAT_KINDS:
        if what == prefix or (prefix.endswith("_") and what.startswith(prefix)):
            return label
    return N_("other actions")


def by_kind(acts: list[dict]) -> list[tuple[str, int, int]]:
    """(kind, strong, weak) of these actions, the most first; repeats count."""
    by: dict[str, list[int]] = {}
    for a in acts:
        n = 1 + int((a.get("repeat") or {}).get("n") or 0)
        c = by.setdefault(_chat_kind(str(a.get("what") or "")), [0, 0])
        c[0 if a.get("certainty") == STRONG else 1] += n
    return [(k, s, w) for k, (s, w) in sorted(by.items(), key=lambda kv: -sum(kv[1]))]


def chat_text(account: str | None = None, days: int = CHAT_DAYS) -> str:
    """`/actions [account]` in the chat: what an account did in the last `days` days, by kind, with how sure Arx is;
    without an account, one line each."""
    from arx.redact import printable
    if not account:
        idx = load_state().get("index") or {}
        lines = [tr("▸ Arx: what each account did ({n} recorded action(s))",
                    n=sum(int(e.get("n") or 0) for e in idx.values()))]
        for u, e in sorted(idx.items(), key=lambda kv: -int(kv[1].get("n") or 0))[:20]:
            lines.append(tr("  {user}: {n} · strong {s} · weak {w} · last {last}", user=printable(u), n=e.get("n", 0),
                            s=e.get("strong", 0), w=e.get("weak", 0), last=str(e.get("last") or "?")))
        if not idx:
            lines.append(tr("  Nothing recorded yet: Arx records what accounts do from the moment it guards the server."))
        lines.append(tr("One account:  /actions <account>"))
        return "\n".join(lines)
    acts = read(account, time.time() - days * 86400)
    name = printable(account)
    if not acts:
        return tr("Arx has recorded nothing done by {name} in the last {days} days.", name=name, days=days)
    by = by_kind(acts)
    strong = sum(s for _k, s, _w in by)
    weak = sum(w for _k, _s, w in by)
    lines = [tr("▸ Arx: what {name} did in the last {days} days ({n} action(s) · {s} strong · {w} weak):", name=name,
                days=days, n=strong + weak, s=strong, w=weak)]
    for label, s, w in by:
        lines.append(tr("  · {what}: {n} ({s} strong, {w} weak)", what=tr(label), n=s + w, s=s, w=w))
    last = (acts[-1].get("when") or {}).get("t")
    if isinstance(last, (int, float)):
        lines.append(tr("  the last: {when}", when=time.strftime("%Y-%m-%d %H:%M", time.localtime(last))))
    lines.append(tr("The detail, on the server:  arx users actions {name}  ·  to contain it:  /contain {name}",
                    name=name))
    return "\n".join(lines)
