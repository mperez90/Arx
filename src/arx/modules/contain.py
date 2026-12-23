"""Arx · contain — contain an account: everything at once, reversible, after seeing the list (0.1.3, F3; internal design
in DevelopDocs/coord/0.1.3-diseno-informe-usuarios.md, §6 «Contener una cuenta», §7 and decision 4 of §9).

`arx users contain <account>` shows the plan and changes nothing; with `--apply` (and an Arx account with «decide»,
its key and its code), it does what was listed, item by item, in this order (first what keeps the evidence):

  window      the change window of an Arx account opened from one of its sessions is closed;
  freeze      its sessions and its user services are frozen whole (cgroup.freeze of user-<uid>.slice: what runs there,
              also as root through sudo, stays as it is, for analysis); what it started outside them (loginuid) is
              stopped (SIGSTOP);
  lock        password locked and account expired (accounts_lock: SSH keys do not get in either);
  keys        its authorized_keys go to the vault (quarantine, restorable), never deleted;
  group:<g>   out of each powerful group (gpasswd -d), with the membership kept to put it back;
  sudoers:<f> a sudoers drop-in whose rules are all its own goes to the vault (visudo -c must still pass, or it comes
              back at once); rules that also name others are said, not edited;
  sudo_cache  its cached sudo credentials are removed;
  origin:<ip> where it logged in from lately is blocked (the reversible block of the kernel, with expiry);
  ctr:<id>    a container its session started (per the action log) is paused, the image kept;
  linger      its user services no longer start on their own at boot;
  kill        (only if asked) its frozen processes are ended: after the analysis, never by default.

Everything goes to `arx undo` (each item by its id) and `arx users contain <account> --undo` puts back what is still
in force. What could lock you out is never in the plan by default and is said in plain words: the last account that
can administer the server, the account of whoever asks, or the session it runs in. Root and the accounts services run
as are not contained (contain the service); system accounts without a login shell neither. With `observe_only` (Arx's
test mode) nothing is applied. From Telegram (decision 4): `/contain <account>` shows the plan and `/contain <account>
<code>` applies the default items, with the second factor of the Arx account bound to the chat.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import time

from arx import config, runcmd
from arx.i18n import N_, tr
from arx.redact import printable

KINDS = ("window", "freeze", "lock", "keys", "group", "sudoers", "sudo_cache", "origin", "ctr", "linger", "kill")
ORDER = {k: i for i, k in enumerate(KINDS)}
STATE = "contained.json"
ORIGIN_DAYS = 30
ORIGINS_MAX = 20
SUDO_TS_DIRS = ("/run/sudo/ts", "/var/run/sudo/ts", "/var/lib/sudo/ts", "/var/db/sudo/ts")
LINGER_DIR = "/var/lib/systemd/linger"
NAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
_POWER_EXTRA = ("sudo", "wheel", "admin")
DANGER = {"last_admin": N_("it is the last account that can administer the server: you could lock yourself out"),
          "self": N_("it is your own account: you would lose this session and your way in"),
          "own_session": N_("your current session runs in it: it would freeze under you")}


def _now() -> float:
    return time.time()


def _state_path():
    return config.state_dir() / STATE


def load() -> dict:
    d = config.read_json(_state_path(), {})
    return d if isinstance(d, dict) else {}


def _save(d: dict) -> None:
    config.write_json(_state_path(), d)


# ── who asks ─────────────────────────────────────────────────────────────────
def requester(proc: str = "/proc") -> dict:
    """The person running this order: the account the kernel gave its login (loginuid, through sudo), and the address
    its SSH session comes from."""
    luid = None
    try:
        with open(f"{proc}/self/loginuid", encoding="ascii", newline="\n") as f:
            v = int(f.read(32).strip() or "-1")
            luid = v if 0 <= v < 4294967295 else None
    except (OSError, ValueError):
        pass
    name = None
    if luid is not None:
        try:
            name = pwd.getpwuid(luid).pw_name
        except KeyError:
            name = None
    ssh = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or "").split()
    return {"user": name, "loginuid": luid, "ip": ssh[0] if ssh else None}


# ── the plan ─────────────────────────────────────────────────────────────────
def _item(kind: str, ident: str, text: str, **kw) -> dict:
    return {"id": ident, "kind": kind, "text": text, "available": True, "why_not": None, "danger": None,
            "default": kind != "kill", "reversible": kind not in ("sudo_cache", "kill", "window"), **kw}


def _services_of(name: str) -> list[str]:
    try:
        from arx.modules import users
        return sorted({u["unit"] for u in users.units() if u.get("user") == name})[:8]
    except Exception:  # noqa: BLE001 - without the units, no service is assumed
        return []


def _groups_of(name: str, primary_gid: int) -> list[str]:
    from arx.modules import users
    power = set(users.GROUP_POWER) | set(_POWER_EXTRA)
    out = []
    for g, (gid, members) in users.read_groups().items():
        if g in power and name in members and gid != primary_gid:
            out.append(g)
    return sorted(out)


def _key_files(acc: dict, notes: list | None = None) -> list[dict]:
    """The files sshd would take this account's keys from, as they are on the disk: [{path, fingerprints, link}].
    Read like users does (safepath, beneath its home, only a regular file of its own or root's). A link (sshd follows
    it) is resolved step by step without opening anything: if it ends in a regular file of the account inside its home,
    that file is the one taken (with `link`: what the link says); if it goes elsewhere or to someone else's file, it is
    not touched and it is said in `notes` (the lock keeps the account out anyway: an expired account does not get in
    with a key either)."""
    from arx.modules import cfgsem, safepath, users
    try:
        sshd = users.sshd_settings()
    except Exception:  # noqa: BLE001
        sshd = None
    uid = acc.get("uid")
    home = (acc.get("home") or "").rstrip("/")
    own = (lambda st, a: st.st_uid in (uid, 0)) if isinstance(uid, int) else None
    out = []
    for path in users.key_files(acc, sshd):
        got, link, real = users.open_account_file("", path, acc, own), None, path
        if got is None:
            rp, target = users._link_target("", path, acc)
            if target is None:
                continue          # nothing there that sshd would use
            if rp is not None and home:
                got = safepath.open_regular(rp, beneath=home)
                if got is not None and got[1].st_uid != uid:
                    os.close(got[0])
                    got = None
            if got is None:
                if notes is not None:
                    notes.append(tr("{path} is a link to {target}, which is not a file of the account in its home: Arx "
                                    "does not move it (the lock keeps the account out)", path=printable(path),
                                    target=printable(str(target))))
                continue
            link, real = target, rp
        fd, st = got
        try:
            if st.st_size == 0:
                continue
            text = os.read(fd, 1 << 20).decode("utf-8", "replace")
        except OSError:
            continue
        finally:
            os.close(fd)
        fps = [e[2] for e in (cfgsem.authorized_keys(text).canon or ()) if len(e) >= 4 and e[0] == "key"]
        out.append({"path": real, "fingerprints": fps[:20], **({"link": path, "target": link} if link else {})})
    return out


def _sudoers_of(name: str, root: str = "") -> tuple[list[str], list[str]]:
    """(drop-ins whose every rule is this account's, files with rules that name it among others)."""
    own, shared = [], []
    for path in sorted(_sudoers_files(root)):
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                lines = f.read(256 * 1024).split("\n")
        except OSError:
            continue
        rules = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith(("#", "Defaults", "@", "Cmnd_",
                                                                                         "Host_", "Runas_",
                                                                                         "User_Alias"))]
        # who a rule is for: what comes before its host («alice, bob ALL=…» is for alice and bob)
        whos = [[w.strip() for w in r.split("=", 1)[0].rsplit(None, 1)[0].split(",") if w.strip()]
                if "=" in r and len(r.split("=", 1)[0].split()) > 1 else [] for r in rules]
        mine = [w for w in whos if name in w]
        if not mine:
            continue
        if all(w == [name] for w in whos) and path.startswith(root + "/etc/sudoers.d/"):
            own.append(path)
        else:
            shared.append(path)
    return own, shared


def _sudoers_files(root: str = "") -> list[str]:
    out = []
    d = root + "/etc/sudoers.d"
    try:
        out = [os.path.join(d, n) for n in os.listdir(d) if not n.startswith(".") and "~" not in n]
    except OSError:
        pass
    if os.path.exists(root + "/etc/sudoers"):
        out.append(root + "/etc/sudoers")
    return out


def _origins_of(name: str, me: dict, now: float) -> list[str]:
    from arx.modules import selfnet, users
    try:
        logins = users.merge_logins(users.journal_logins(ORIGIN_DAYS), users.wtmp_logins()).get(name) or []
    except Exception:  # noqa: BLE001 - without the records, no origin
        logins = []
    out = []
    for e in sorted(logins, key=lambda e: -float(e.get("t") or 0)):
        ip = selfnet.canon(str(e.get("origin") or ""))
        if not ip or now - float(e.get("t") or 0) > ORIGIN_DAYS * 86400 or ip == me.get("ip") or ip in out:
            continue
        out.append(ip)
    return out[:ORIGINS_MAX]


PROCS_MAX = 50000
NERDCTL_ROOT = "/var/lib/nerdctl"


def _read_small(path: str, limit: int = 4096) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


def _containers_of(name: str, uid: int | None = None, proc: str = "/proc") -> list[dict]:
    """The containers that are this account's, whatever runs them (Docker, Podman with or without root, containerd
    with nerdctl, CRI-O), each one by something that does not depend on closeness:
      · its cgroup is under the account's own user slice (Podman without root: its user manager runs it);
      · a process in it carries the account's login identity (Podman with root through sudo: podman and conmon are
        children of the session, not of a daemon);
      · the action log says, with certainty, that the account started it (Docker), or a strong container command of
        its session named it and nerdctl's name store gives that name's id.
    [{id, name, cgroup, runtime, why}]: paused as a whole (cgroup.freeze), the image kept."""
    from arx.modules import containers
    if uid is None:
        try:
            uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            return []
    boxes: dict = {}
    try:
        pids = [n for n in os.listdir(proc) if n.isdigit()][:PROCS_MAX]
    except OSError:
        pids = []
    for pid in pids:
        cg = _read_small(f"{proc}/{pid}/cgroup")
        box = containers.identify(cg) if cg else None
        if not box or box["runtime"] in containers.SYSTEM_CONTAINERS:
            continue
        b = boxes.setdefault(box["cgroup"], {**box, "loginuids": set()})
        luid = _read_small(f"{proc}/{pid}/loginuid", 32).strip()
        if luid.isdigit():
            b["loginuids"].add(int(luid))
    mine: dict = {}
    own_slice = f"user.slice/user-{uid}.slice/"
    for cg, b in boxes.items():
        if cg.startswith(own_slice) or ("/" + own_slice) in "/" + cg:
            mine[cg] = {**b, "why": "user_slice"}
        elif uid in b["loginuids"]:
            mine[cg] = {**b, "why": "loginuid"}
    by_id = {b["id"]: cg for cg, b in boxes.items()}
    for cid, why, cname in _logged_containers(name):
        cg = by_id.get(cid)
        if cg and cg not in mine:
            mine[cg] = {**boxes[cg], "why": why, "name": cname}
    return [{"id": b["id"], "name": b.get("name"), "cgroup": cg, "runtime": b["runtime"], "why": b["why"]}
            for cg, b in sorted(mine.items())]


def _logged_containers(name: str) -> list[tuple[str, str, str | None]]:
    """(id, why, name) of what the action log says, with certainty, the account started: Docker's container starts,
    and the containers its session named with nerdctl (their id from nerdctl's name store)."""
    from arx.modules import actionlog
    out = []
    try:
        acts = actionlog.read(name, what=("container_start", "container_cmd"))
    except Exception:  # noqa: BLE001
        acts = []
    for a in acts:
        if a.get("certainty") != actionlog.STRONG:
            continue
        o = a.get("object") or {}
        if a.get("what") == "container_start":
            cid = str(o.get("id") or "")
            if re.fullmatch(r"[0-9a-f]{64}", cid):
                out.append((cid, "action_log", o.get("container")))
        elif o.get("tool") == "nerdctl" and o.get("name") and NAME_RE.fullmatch(str(o["name"]).lower() or "-"):
            cid = _nerdctl_id(str(o["name"]))
            if cid:
                out.append((cid, "action_log", str(o["name"])))
    return out


def _nerdctl_id(cname: str) -> str | None:
    """The id nerdctl's name store gives a container name (in any namespace), or None."""
    import glob
    for p in glob.glob(f"{NERDCTL_ROOT}/*/names/*/{glob.escape(cname)}")[:8]:
        cid = _read_small(p, 128).strip()
        if re.fullmatch(r"[0-9a-f]{64}", cid):
            return cid
    return None


def _windows_of(uid: int) -> list[dict]:
    try:
        from arx.modules import actionlog
        ws = actionlog._gate_windows()
    except Exception:  # noqa: BLE001
        return []
    now = _now()
    return [w for w in ws if w.get("loginuid") == uid and float(w.get("until") or 0) > now]


def _outside_pids(uid: int) -> dict:
    """What its sessions started that runs outside them (a `sudo systemd-run`, a job): {exe: [(pid, birth)]}."""
    from arx.modules.response import accounts_lock
    slice_ = f"/user.slice/user-{uid}.slice/"
    out: dict = {}
    for p in accounts_lock._account_processes(uid):
        pid = p["pid"]
        try:
            with open(f"/proc/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
                cg = f.read(4096)
            exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        if slice_ in cg or pid in (os.getpid(), os.getppid(), 1):
            continue
        out.setdefault(exe, []).append((pid, p.get("birth")))
    return out


def plan(name: str, cfg: dict | None = None, me: dict | None = None, now: float | None = None) -> dict:
    """What containing `name` would do, item by item, with what each one risks. Changes nothing."""
    from arx.modules.response import accounts_lock
    now = _now() if now is None else now
    me = requester() if me is None else me
    out = {"user": name, "items": [], "refusal": None, "notes": [], "requester": me.get("user")}
    if not NAME_RE.fullmatch(name or ""):
        out["refusal"] = tr("that is not an account name")
        return out
    try:
        p = pwd.getpwnam(name)
    except KeyError:
        out["refusal"] = tr("there is no account {name} on this server", name=printable(name))
        return out
    acc = {"name": name, "uid": p.pw_uid, "gid": p.pw_gid, "home": p.pw_dir, "shell": p.pw_shell}
    out["uid"] = p.pw_uid
    if p.pw_uid == 0:
        out["refusal"] = tr("{name} is the administrator (uid 0): Arx never contains it; contain the accounts that "
                            "become it", name=printable(name))
        return out
    services = _services_of(name)
    system = p.pw_uid < 1000
    login_shell = accounts_lock._login_shell(name)
    out["services"] = services
    if system and not login_shell and not services:
        out["refusal"] = tr("{name} is a system account that cannot log in: there is nothing to contain",
                            name=printable(name))
        return out
    serves = bool(services) or system
    why_service = tr("it runs {units}: containing the account would stop them; contain the service instead",
                     units=", ".join(services)) if services else \
        tr("it is a system account (uid {uid}): its processes are the system's", uid=p.pw_uid)
    last_admin = accounts_lock._leaves_no_admin(name)
    myself = me.get("user") == name or me.get("loginuid") == p.pw_uid
    items = out["items"]
    for w in _windows_of(p.pw_uid):
        items.append(_item("window", "window", tr("close the change window of the Arx account {a}, opened from its "
                                                  "session {s}", a=printable(str(w.get("account"))), s=w.get("ses")),
                           ses=w.get("ses") if type(w.get("ses")) is int else None))
    it = _item("freeze", "freeze", tr("freeze its sessions and its user services as they are (what runs in them, also "
                                       "as root through sudo)"))
    outside = {} if serves else _outside_pids(p.pw_uid)
    if outside:
        it["text"] += " " + tr("and stop {n} process(es) its sessions started outside them", n=sum(map(len,
                                                                                                    outside.values())))
        it["outside"] = {exe: [[pid, b] for pid, b in v] for exe, v in outside.items()}
    if serves:
        it.update(available=False, why_not=why_service, default=False)
    elif myself:
        it.update(danger="own_session", default=False)
    items.append(it)
    it = _item("lock", "lock", tr("lock its password and expire the account (no entry by password or by SSH key)"))
    if serves:
        it.update(available=False, why_not=why_service, default=False)
    elif last_admin or myself:
        it.update(danger="last_admin" if last_admin else "self", default=False)
    items.append(it)
    for k in _key_files(acc, out["notes"]):
        fps = ", ".join(k["fingerprints"][:3]) + (" …" if len(k["fingerprints"]) > 3 else "")
        text = tr("take its SSH keys out of {path} to the vault ({n}: {fps})", path=printable(k["path"]),
                  n=len(k["fingerprints"]), fps=printable(fps) or "—")
        if k.get("link"):
            text += " " + tr("(where the link {link} leads)", link=printable(k["link"]))
        it = _item("keys", f"keys:{k['path']}", text, path=k["path"], fingerprints=k["fingerprints"])
        if myself or last_admin:
            it.update(danger="self" if myself else "last_admin", default=False)
        items.append(it)
    admin_groups = {"sudo", "wheel", "admin"}
    for g in _groups_of(name, p.pw_gid):
        it = _item("group", f"group:{g}", tr("take it out of the group {group}", group=g), group=g)
        if (last_admin or myself) and g in admin_groups:
            it.update(danger="last_admin" if last_admin else "self", default=False)
        items.append(it)
    own, shared = _sudoers_of(name)
    for f in own:
        it = _item("sudoers", f"sudoers:{f}", tr("move {path} (its sudo rules) to the vault", path=printable(f)),
                   path=f)
        if last_admin or myself:
            it.update(danger="last_admin" if last_admin else "self", default=False)
        items.append(it)
    for f in shared:
        out["notes"].append(tr("{path} also has rules that name {name} with others: Arx does not edit it; change it "
                               "with visudo", path=printable(f), name=printable(name)))
    if any(os.path.exists(f"{d}/{name}") for d in SUDO_TS_DIRS):
        items.append(_item("sudo_cache", "sudo_cache", tr("forget its cached sudo credentials")))
    from arx.modules.response import policy
    for ip in _origins_of(name, me, now):
        it = _item("origin", f"origin:{ip}", tr("block {ip}, where it logged in from lately (it expires on its own)",
                                                ip=ip), ip=ip)
        reason = policy.protected_reason({"kind": "auth_bruteforce", "sev": "high", "target": {"ip": ip},
                                          "origin_of": name}, cfg)
        if reason:   # an address Arx never blocks (yours, the server's, a network you trust)
            it.update(available=False, why_not=reason, default=False)
        items.append(it)
    for c in _containers_of(name, p.pw_uid):
        items.append(_item("ctr", f"ctr:{c['id'][:12]}", tr("pause the {runtime} container {name} it started, keeping "
                                                             "the image", runtime=c["runtime"],
                                                             name=printable(str(c.get("name") or c["id"][:12]))),
                           cid=c["id"], cgroup=c["cgroup"], why=c["why"]))
    if os.path.exists(f"{LINGER_DIR}/{name}") and not serves:
        items.append(_item("linger", "linger", tr("stop its user services from starting on their own at boot")))
    if not serves:
        it = _item("kill", "kill", tr("end its processes (after the analysis: never by default)"))
        if myself:
            it["danger"] = "own_session"
        items.append(it)
    if last_admin:
        out["notes"].append(tr(DANGER["last_admin"]))
    if myself:
        out["notes"].append(tr("{name} is the account you are using right now", name=printable(name)))
    items.sort(key=lambda i: ORDER.get(i["kind"], 99))
    return out


def chosen(pl: dict, wanted: list[str] | None, accept_lockout: bool = False) -> tuple[list[dict], list[str]]:
    """The items to apply: the default ones, or those named (by id or by kind). What could lock someone out only when
    named AND accepted. (items, problems)."""
    problems = []
    avail = [i for i in pl["items"] if i["available"]]
    if not wanted:
        return [i for i in avail if i["default"]], problems
    out = []
    for w in wanted:
        hits = [i for i in avail if i["id"] == w or i["kind"] == w]
        if not hits:
            problems.append(tr("{w} is not in the plan (see it with  arx users contain {name})", w=printable(w),
                               name=printable(pl["user"])))
        out += [h for h in hits if h not in out]
    for i in out:
        if i["danger"] and not accept_lockout:
            problems.append(tr("{id}: {danger}. To do it anyway, add  --accept-lockout", id=i["id"],
                               danger=tr(DANGER[i["danger"]])))
    return sorted(out, key=lambda i: ORDER.get(i["kind"], 99)), problems


# ── applying ─────────────────────────────────────────────────────────────────
def _finding(name: str, item: dict, stamp: str, by: str) -> dict:
    return {"kind": "account_contained", "sev": "high", "fp_key": f"contain|{name}|{stamp}|{item['id']}",
            "detail": tr("containment of {name} ({by}): {what}", name=name, by=by, what=item["text"]),
            "target": {"user": name}}


def _register(finding: dict, revert: dict) -> str:
    """In the block registry (what `arx undo` lists and undoes), by the fingerprint of this item."""
    from arx.modules.response import blocking, policy
    blocking.register_block(finding, revert, ttl_min=None)
    return policy.fingerprint(finding)


def _run(argv: list[str]) -> tuple[bool, str]:
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=20)
    except (OSError, Exception) as e:  # noqa: BLE001 - a tool that does not answer: the item is not done
        return False, type(e).__name__
    return r.returncode == 0, (getattr(r, "stderr", "") or "").strip()[:120]


def _apply_one(name: str, uid: int, item: dict, stamp: str, by: str, cfg: dict | None) -> dict:
    from arx.modules.response import accounts_lock, actuators, quarantine
    k = item["kind"]
    f = _finding(name, item, stamp, by)
    res = {"id": item["id"], "text": item["text"], "ok": False, "undo": None}
    if k == "window":
        from arx.modules import selfprotect
        # only the window one of its sessions opened: another account's window, opened since, stays open
        r = selfprotect.ask_gate({"op": "lock", "loginuid": uid, "ses": item.get("ses")}) or {}
        res.update(ok=bool(r.get("ok")), done=tr("the change window is closed") if r.get("closed") else
                   tr("its change window was already closed (another one, if open, is not its own)"))
    elif k == "freeze":
        rv = {"tool": "user_freeze", "uid": uid, "slice": f"user.slice/user-{uid}.slice"}
        ok = actuators.REGISTRY["user_freeze"].apply(rv)
        fps = []
        if ok:
            fps.append(_register(f, rv))
        for exe, procs in (item.get("outside") or {}).items():
            pids = [int(p) for p, _b in procs]
            births = {str(p): b for p, b in procs if isinstance(b, int)}
            stopped = [p for p in pids if _stop(p, births.get(str(p)))]
            if stopped:
                ok = True
                f2 = dict(f, fp_key=f"{f['fp_key']}|{exe}")
                fps.append(_register(f2, {"tool": "sigstop", "pids": stopped, "exe": exe, "births": births}))
        res.update(ok=ok, undo=fps, done=tr("frozen: nothing it runs moves until it is thawed (arx undo)"))
    elif k == "lock":
        locked, msg = accounts_lock._lock_account(name, f, allow_last_admin=True)
        res.update(ok=locked, done=msg, undo=[f"user:{name}"] if locked else None)
    elif k == "keys":
        kept = quarantine.quarantine_file(item["path"], restorable=True, persistence=True)
        ok = bool(kept) and getattr(kept, "how", "moved") in ("moved", "link", "neutralized", "renamed")
        res.update(ok=ok, undo=[f"quarantine:{os.path.basename(str(kept))}"] if ok else None,
                   done=tr("{path} is in the vault (arx undo puts it back)", path=item["path"]) if ok else
                   tr("could not move {path}", path=item["path"]))
    elif k == "group":
        rv = {"tool": "gpasswd", "user": name, "uid": uid, "group": item["group"]}
        ok = actuators.REGISTRY["gpasswd"].apply(rv)
        res.update(ok=ok, undo=[_register(f, rv)] if ok else None, done=tr("out of {group}", group=item["group"]))
    elif k == "sudoers":
        kept = quarantine.quarantine_file(item["path"], restorable=True, persistence=True)
        ok = bool(kept)
        if ok and runcmd.tool("visudo") and not _run(["visudo", "-c"])[0]:
            quarantine.restore_quarantined(os.path.basename(str(kept)))
            ok = False
            res["done"] = tr("sudo would not work without {path}: put back", path=item["path"])
        else:
            res["done"] = tr("{path} is in the vault", path=item["path"])
        res.update(ok=ok, undo=[f"quarantine:{os.path.basename(str(kept))}"] if ok else None)
    elif k == "sudo_cache":
        gone = []
        for d in SUDO_TS_DIRS:
            p = f"{d}/{name}"
            try:
                os.unlink(p)
                gone.append(p)
            except OSError:
                continue
        res.update(ok=bool(gone), done=tr("cached sudo credentials removed"))
    elif k == "origin":
        msg = accounts_lock._block_origin(item["ip"], name, cfg)
        res.update(ok=bool(msg), done=msg or "")
    elif k == "ctr":
        rv = {"tool": "ctr_freeze", "cid": item["cid"], "cgroup": item["cgroup"]}
        from arx.modules.response import freezer
        ok = freezer._freeze_container(item["cgroup"], True)
        res.update(ok=ok, undo=[_register(f, rv)] if ok else None, done=tr("paused"))
    elif k == "linger":
        rv = {"tool": "linger", "user": name, "uid": uid}
        ok = actuators.REGISTRY["linger"].apply(rv)
        res.update(ok=ok, undo=[_register(f, rv)] if ok else None, done=tr("linger off"))
    elif k == "kill":
        closed, alive = accounts_lock._close_sessions(uid)
        res.update(ok=not alive, done=tr("{n} process(es) ended, {m} still alive", n=len(closed), m=len(alive)))
    return res


def _stop(pid: int, birth) -> bool:
    import signal
    from arx.modules.response import _base
    return bool(_base._signal(pid, signal.SIGSTOP, **({"birth": birth} if isinstance(birth, int) else {})))


def apply(pl: dict, items: list[dict], by: str, cfg: dict | None = None, now: float | None = None) -> dict:
    """Do the chosen items, in order; each one goes to `arx undo`. The report says what was done and what was not."""
    now = _now() if now is None else now
    name, uid = pl["user"], pl["uid"]
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    done = []
    for item in items:
        try:
            done.append(_apply_one(name, uid, item, stamp, by, cfg))
        except Exception as e:  # noqa: BLE001 - one item failing never stops the others
            done.append({"id": item["id"], "text": item["text"], "ok": False, "done": type(e).__name__, "undo": None})
    if any(d["ok"] for d in done if d["id"].startswith(("group:", "sudoers:", "lock"))):
        _refresh_gate()
    d = load()
    d[name] = {"at": now, "by": by, "uid": uid, "stamp": stamp,
               "items": [{k: x.get(k) for k in ("id", "text", "ok", "undo", "done")} for x in done]}
    _save(d)
    from arx.modules.response import _base
    _base.record({"kind": "account_contained", "sev": "high", "detail": tr("account {name} contained by {by}: {n} of "
                                                                          "{m} item(s) done", name=name, by=by,
                                                                          n=sum(1 for x in done if x["ok"]),
                                                                          m=len(done)),
                  "target": {"user": name}, "by": by, "items": [{"id": x["id"], "ok": x["ok"]} for x in done],
                  "fp_key": f"account_contained|{name}|{stamp}"})
    return {"user": name, "done": done, "stamp": stamp}


def _refresh_gate() -> None:
    """The gate's view of who administers follows at once (prevention mode: an account out of sudo is no longer
    let through as an administrator)."""
    try:
        from arx.modules import gate, guard
        if gate.settings(None)["mode"] != "off":
            guard._gate_admins_compute(None)
    except Exception as _err:  # noqa: BLE001 - the guard recomputes it on its next sweep anyway
        from arx.modules import vitals
        vitals.swallowed("contain._refresh_gate", _err)


def undo_all(name: str, by: str) -> list[tuple[str, bool, str]]:
    """Put back what is still in force of the last containment of `name`."""
    from arx.modules.response import accounts_lock, blocking, quarantine
    rec = load().get(name)
    out = []
    if not rec:
        return out
    for it in reversed(rec.get("items") or []):
        for u in it.get("undo") or []:
            if not u:
                continue
            if u.startswith("user:"):
                msg = accounts_lock.unlock_account(name) or ""
                out.append((it["id"], not blocking.revert_failed(msg), msg))
            elif u.startswith("quarantine:"):
                msg = quarantine.restore_quarantined(u.split(":", 1)[1]) or ""
                out.append((it["id"], msg.startswith(tr("restored")), msg))
            else:
                ok, msg = blocking.unblock(u, by=by, exact=True)
                out.append((it["id"], ok, msg))
    d = load()
    d.pop(name, None)
    _save(d)
    from arx.modules.response import _base
    _base.record({"kind": "account_released", "sev": "med", "detail": tr("containment of {name} undone by {by}",
                                                                        name=name, by=by),
                  "target": {"user": name}, "by": by, "fp_key": f"account_released|{name}|{int(_now())}"})
    if any(i.startswith(("group:", "sudoers:", "lock")) for i, ok, _m in out if ok):
        _refresh_gate()
    return out


# ── how it reads ─────────────────────────────────────────────────────────────
def preview_text(pl: dict) -> str:
    lines = [tr("▸ Arx: containing {name} would do this (nothing has been changed):", name=printable(pl["user"]))]
    if pl.get("refusal"):
        return tr("▸ Arx: {name} is not contained: {why}", name=printable(pl["user"]), why=pl["refusal"])
    for i in pl["items"]:
        mark = "[x]" if i["available"] and i["default"] else "[ ]"
        lines.append(f"  {mark} {i['id']}: {printable(i['text'])}")
        if not i["available"]:
            lines.append("        " + tr("not available: {why}", why=printable(i["why_not"])))
        elif i["danger"]:
            lines.append("        ⚠ " + tr(DANGER[i["danger"]]) + " · " + tr("only if you name it, with "
                                                                              "--accept-lockout"))
        if not i["reversible"]:
            lines.append("        " + tr("it cannot be undone"))
    for n in pl.get("notes") or []:
        lines.append("  · " + printable(n))
    lines.append(tr("\n  [x] is done with  arx users contain {name} --apply  (or choose:  --items id,id). Everything "
                    "reversible goes to  arx undo.", name=printable(pl["user"])))
    return "\n".join(lines)


# ── the command ──────────────────────────────────────────────────────────────
def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def cli(name: str, do_apply: bool = False, items: str | None = None, yes: bool = False, accept_lockout: bool = False,
        undo: bool = False, as_json: bool = False, authorize=None, ask=None, cfg: dict | None = None) -> int:
    if not _is_root():
        print(tr("arx users contain needs root (it locks, freezes and moves what belongs to the account)"))
        return 2
    cfg = config.load_config() if cfg is None else cfg
    ask = input if ask is None else ask
    if undo:
        if not load().get(name):
            print(tr("Arx has no containment of {name} in force.", name=printable(name)))
            return 1
        who = authorize("decide", f"users contain {name} --undo") if authorize else "root"
        if not who:
            return 1
        for ident, ok, msg in undo_all(name, who if isinstance(who, str) else "root"):
            print(("  ✓ " if ok else "  ⚠ ") + f"{ident}: {printable(msg)}")
        return 0
    pl = plan(name, cfg)
    if as_json and not do_apply:
        import sys
        sys.stdout.write(json.dumps(pl, ensure_ascii=False, indent=1) + "\n")
        return 0 if not pl.get("refusal") else 1
    print(preview_text(pl))
    if pl.get("refusal") or not do_apply:
        return 0 if not pl.get("refusal") else 1
    if cfg.get("observe_only"):
        print(tr("⚠ Arx is in its test mode (observe_only): it applies nothing. Turn it off with  arx config set "
                 "observe_only false"))
        return 1
    todo, problems = chosen(pl, [x.strip() for x in (items or "").split(",") if x.strip()] or None, accept_lockout)
    for p in problems:
        print("  ⚠ " + p)
    if problems or not todo:
        if not todo and not problems:
            print(tr("Nothing to apply."))
        return 1
    print(tr("\n  It will apply: {ids}", ids=", ".join(i["id"] for i in todo)))
    if not yes:
        try:
            if ask(tr("  Contain {name} now? [y/N] ", name=printable(name))).strip().lower() not in ("y", "s", "yes",
                                                                                                   "si", "sí"):
                print(tr("Nothing was changed."))
                return 1
        except EOFError:
            return 1
    who = authorize("decide", f"users contain {name} " + ",".join(i["id"] for i in todo)) if authorize else "root"
    if not who:
        return 1
    rep = apply(pl, todo, who if isinstance(who, str) else "root", cfg)
    for d in rep["done"]:
        print(("  ✓ " if d["ok"] else "  ⚠ ") + f"{d['id']}: {printable(str(d.get('done') or ''))}")
    print(tr("\n  Undo an item:  arx undo  ·  undo all of it:  arx users contain {name} --undo",
             name=printable(name)))
    return 0 if all(d["ok"] for d in rep["done"]) else 1


def telegram(name: str, code: str | None, by: str, cfg: dict | None = None) -> str:
    """`/contain <account>`: the plan; with the code (checked by the caller), the default items applied."""
    pl = plan(name, cfg, me={"user": None, "loginuid": None, "ip": None})
    if pl.get("refusal"):
        return preview_text(pl)
    if code is None:
        text = preview_text(pl).rsplit("\n\n", 1)[0]
        return text + "\n\n" + tr("[x] is applied with  /contain {name} <code>  (the code of your authenticator). "
                                   "Choosing items, and what could lock you out, only on the server.", name=name)
    if (cfg or {}).get("observe_only"):
        return tr("Arx is in its test mode (observe_only): it applies nothing.")
    todo, _problems = chosen(pl, None)
    rep = apply(pl, todo, by, cfg)
    return "\n".join([tr("Account {name} contained:", name=name)] +
                     [("✓ " if d["ok"] else "⚠ ") + f"{d['id']}: {d.get('done') or ''}" for d in rep["done"]] +
                     [tr("Undo it on the server:  arx users contain {name} --undo", name=name)])
