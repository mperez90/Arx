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

KINDS = ("window", "freeze", "unit", "timer", "ctr", "lock", "keys", "group", "sudoers", "task", "sudo_cache", "origin",
         "linger", "kill")
ORDER = {k: i for i, k in enumerate(KINDS)}
STATE = "contained.json"
ORIGIN_DAYS = 30
ORIGINS_MAX = 20
SUDO_TS_DIRS = ("/run/sudo/ts", "/var/run/sudo/ts", "/var/lib/sudo/ts", "/var/db/sudo/ts")
LINGER_DIR = "/var/lib/systemd/linger"
NAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
_POWER_EXTRA = ("sudo", "wheel", "admin")
# what never touches whether the account can get in and administer: the only kinds that may go by default when it is
# the last administrator or whoever asks (anything else, also a kind added later, is not by default then)
ACCESS_SAFE = frozenset({"window", "unit", "timer", "ctr", "task", "sudo_cache", "linger"})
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
    return {"user": name, "loginuid": luid, "ip": _session_ip(proc), "loginuids": [luid] if luid is not None else []}


def _session_ip(proc: str = "/proc") -> str | None:
    """Where the session of whoever asks comes from: its audit session, asked to logind (sudo's env_reset takes
    SSH_CONNECTION away, so the environment is only the last resort)."""
    from arx.modules import selfnet
    try:
        with open(f"{proc}/self/sessionid", encoding="ascii", newline="\n") as f:
            ses = int(f.read(32).strip() or "-1")
    except (OSError, ValueError):
        ses = -1
    if 0 <= ses < 4294967295 and runcmd.tool("loginctl"):
        ok, out = _run_out(["loginctl", "show-session", str(ses), "-p", "RemoteHost", "--value"])
        ip = selfnet.canon(out.strip()) if ok else None
        if ip:
            return ip
    ssh = (os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT") or "").split()
    return selfnet.canon(ssh[0]) if ssh else None


def _run_out(argv: list[str]) -> tuple[bool, str]:
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=10)
    except Exception:  # noqa: BLE001
        return False, ""
    return r.returncode == 0, (r.stdout or "")[:4096]


BINDINGS = "arx-bindings.json"


def _bindings_path():
    return config.state_dir() / BINDINGS


def bindings() -> dict:
    d = config.read_json(_bindings_path(), {})
    return d if isinstance(d, dict) else {}


def bind(account: str | None, proc: str = "/proc") -> None:
    """An Arx account authorized from a session of this server: that session's account (its login identity) is
    bound to it. Only ever used to protect: an account bound to whoever asks is never contained by default."""
    if not account or not isinstance(account, str) or account in ("root", "word"):
        return
    me = requester(proc)
    if me.get("loginuid") is None:
        return
    try:
        d = bindings()
        mine = d.setdefault(account, {})
        mine[str(me["loginuid"])] = {"user": me.get("user"), "at": int(_now())}
        config.write_json(_bindings_path(), d)
    except OSError:
        pass


def chat_requester(account: str | None) -> dict:
    """Who asks from a chat: the Arx account bound to it, as the server knows it: the system accounts bound to that
    Arx account (from where it authorized on this server) and the login identities its change windows were opened
    from. Never by its name. `bound`: whether Arx knows any (if not, the chat asks)."""
    me = {"user": None, "loginuid": None, "ip": None, "loginuids": [], "bound": False}
    if not account:
        return me
    uids = {int(u) for u in (bindings().get(account) or {}) if str(u).isdigit()}
    try:
        from arx.modules import actionlog
        uids |= {w["loginuid"] for w in actionlog._gate_windows()
                 if w.get("account") == account and type(w.get("loginuid")) is int}
    except Exception:  # noqa: BLE001
        pass
    me["loginuids"] = sorted(uids)
    me["bound"] = bool(uids)
    return me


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


def _origins_of(name: str, me: dict, now: float) -> list[dict]:
    """Where it logged in from lately: [{ip, shared}]: `shared` names the other accounts that logged in from that same
    address in those days (an office, a VPN): blocking it would leave them out, so it is never by default. The address
    of whoever asks never."""
    from arx.modules import selfnet, users
    try:
        every = users.merge_logins(users.journal_logins(ORIGIN_DAYS), users.wtmp_logins()) or {}
    except Exception:  # noqa: BLE001 - without the records, no origin
        every = {}
    by_ip: dict = {}
    for acct, es in every.items():
        for e in es or []:
            ip = selfnet.canon(str(e.get("origin") or ""))
            if ip and now - float(e.get("t") or 0) <= ORIGIN_DAYS * 86400:
                by_ip.setdefault(ip, set()).add(acct)
    out: list[dict] = []
    mine = me.get("ip")
    for e in sorted(every.get(name) or [], key=lambda e: -float(e.get("t") or 0)):
        ip = selfnet.canon(str(e.get("origin") or ""))
        if not ip or now - float(e.get("t") or 0) > ORIGIN_DAYS * 86400 or ip == mine or any(o["ip"] == ip for o in out):
            continue
        out.append({"ip": ip, "shared": sorted(by_ip.get(ip, set()) - {name})})
    return out[:ORIGINS_MAX]


# ── the last way in of whoever administers ───────────────────────────────────
def _groups_of_acct(name: str, gid: int) -> list[str]:
    from arx.modules import users
    out = []
    for g, (ggid, members) in users.read_groups().items():
        if ggid == gid or name in members:
            out.append(g)
    return out


def _sshd_for(user: str, addr: str | None) -> dict | None:
    """What sshd would apply to this account coming from `addr` (sshd -T -C user=…,host=…,addr=…: its Match blocks
    too); without it, the global settings."""
    from arx.modules import users
    exe = runcmd.tool("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
    base = users.sshd_settings()
    if not exe or base is None or not NAME_RE.fullmatch(user):
        return base
    a = addr if addr and re.fullmatch(r"[0-9a-fA-F:.]{2,45}", addr) else "127.0.0.1"
    ok, out = _run_out([exe, "-T", "-C", f"user={user},host=localhost,addr={a}"])
    if not ok or not out.strip():
        return base
    pairs = [(ln.strip().partition(" ")[0].lower(), ln.strip().partition(" ")[2].strip())
             for ln in out.split("\n") if ln.strip()]
    d = users._sshd_parse(pairs)
    for k, v in pairs:     # what _sshd_parse does not keep and decides whether a key gets in
        if k in ("pubkeyauthentication", "permitrootlogin", "passwordauthentication",
                 "kbdinteractiveauthentication", "authenticationmethods"):
            d[k] = v
    merged = {**base, **{k: (v.lower() if isinstance(v, str) and k not in ("authorizedkeysfile",
                                                                         "authorizedkeyscommand") else v)
                         for k, v in d.items()}}
    return merged


def _key_lets_in(k: dict) -> bool:
    """A key that gives a shell: no forced command, not «restrict», not tied to an origin (from=) Arx cannot vouch for."""
    opts = set(k.get("options") or [])
    return not k.get("forced") and "restrict" not in opts and not k.get("from")


def _sudo_works(user: str, pw_ok: bool) -> bool:
    """Can it administer once in: root itself, or sudo that gives root without a password, or with one it has."""
    if user == "root":
        return True
    from arx.modules import users
    try:
        out = users.sudo_list(user)
    except Exception:  # noqa: BLE001
        return False
    grants = users.sudo_grants(out) if out else []
    roots = [g for g in grants if g.get("root")]
    return any(g.get("nopasswd") for g in roots) or (bool(roots) and pw_ok)


def _gets_in(user: str, sshd: dict | None | str = "auto", addr: str | None = None) -> bool:
    """Can this account still get in today AND administer, as sshd is really set for it (sshd -T -C: its Match blocks,
    AllowUsers, DenyUsers, PermitRootLogin, PubkeyAuthentication, passwords): by a key that gives a shell, or by its
    password where a password alone is enough; and once in, root itself or a sudo that works (without a password, or
    with one it has). Without sshd here, its password on the console."""
    from arx.modules import users
    from arx.modules.response import accounts_lock
    fields = accounts_lock._shadow_entry(user)
    if fields is None:
        return False
    if fields[7].isdigit() and int(fields[7]) <= int(time.time() // 86400):
        return False
    pw_ok = bool(fields[1]) and fields[1][0] not in "!*"
    try:
        p = pwd.getpwnam(user)
    except KeyError:
        return False
    if sshd == "auto":
        sshd = _sshd_for(user, addr)
    if sshd is None:
        return pw_ok and _sudo_works(user, pw_ok)
    if not users.ssh_lets_in(user, _groups_of_acct(user, p.pw_gid), sshd):
        return False
    root_keys_ok = not (user == "root" and sshd.get("permitrootlogin") in ("no", "forced-commands-only"))
    by_key = False
    if sshd.get("pubkeyauthentication", "yes") != "no" and root_keys_ok:
        acc = {"name": user, "uid": p.pw_uid, "gid": p.pw_gid, "home": p.pw_dir, "shell": p.pw_shell}
        try:
            by_key = any(_key_lets_in(k) for k in users.authorized_keys(acc, sshd))
        except Exception:  # noqa: BLE001 - its keys could not be read: they do not count
            by_key = False
    by_pw = pw_ok and users.ssh_password_alone(user, sshd)
    return (by_key or by_pw) and _sudo_works(user, pw_ok)


def _last_admin(name: str) -> bool:
    """Would containing `name` leave nobody who administers and can still get in? Unknown counts as yes."""
    from arx.modules.response import accounts_lock
    try:
        admins = set(accounts_lock._admin_accounts())
    except Exception:  # noqa: BLE001
        return True
    return name in admins and not any(_gets_in(a, "auto", _last_origin(a)) for a in sorted(admins - {name}))


def admin_doors(exclude: set | None = None) -> list[str]:
    """The accounts that administer and can get in right now (the same test as the last administrator: sshd as it
    really is for each, a key that gives a shell or a password that is enough, and sudo that works)."""
    from arx.modules.response import accounts_lock
    try:
        admins = set(accounts_lock._admin_accounts()) - set(exclude or ())
    except Exception:  # noqa: BLE001
        return []
    return [a for a in sorted(admins) if _gets_in(a, "auto", _last_origin(a))]


def _last_origin(user: str) -> str | None:
    """Where that account logged in from last (for sshd's Match blocks by address)."""
    from arx.modules import users
    try:
        es = (users.merge_logins(users.journal_logins(ORIGIN_DAYS), users.wtmp_logins()) or {}).get(user) or []
    except Exception:  # noqa: BLE001
        return None
    es = sorted(es, key=lambda e: -float(e.get("t") or 0))
    return str(es[0].get("origin") or "") or None if es else None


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


# ── what it launched as root, outside its slice (from the action log) ───────
CGROUP_FS = "/sys/fs/cgroup"
SHARED_TASKS = ("/etc/crontab", "/var/spool/cron/crontabs/root", "/var/spool/cron/root")


def _unit_name(u: str | None) -> str | None:
    if not u or not re.fullmatch(r"[A-Za-z0-9@_.:\\-]{1,200}", u):
        return None
    return u if u.endswith((".service", ".scope", ".timer", ".socket", ".path")) else u + ".service"


def _live(unit: str) -> bool:
    """A unit with processes now (its cgroup in system.slice, not empty)."""
    try:
        with open(f"{CGROUP_FS}/system.slice/{unit}/cgroup.procs", "rb") as f:
            return bool(f.read(64).strip())
    except OSError:
        return False


def _packaged_unit(unit: str) -> bool:
    try:
        from arx.modules import pkgdb
        return any(pkgdb.owner(f"{d}/{unit}") for d in ("/usr/lib/systemd/system", "/lib/systemd/system",
                                                         "/etc/systemd/system"))
    except Exception:  # noqa: BLE001
        return False


def _launched(name: str, notes: list) -> list[dict]:
    """Items for what the account set running as root outside its own slice, as the action log says (strong by
    default, weak only by name): units it launched with systemd-run or created or enabled (their cgroup frozen),
    timers (stopped), cron tasks it created whole (to the vault); a shared crontab it changed is said."""
    from arx.modules import actionlog
    try:
        acts = actionlog.read(name, what=("service_run", "service_create", "service_enable", "task_create",
                                          "task_change"))
    except Exception:  # noqa: BLE001
        return []
    out: dict = {}
    runs_without_unit = []
    for a in acts:
        o, sure = a.get("object") or {}, a.get("certainty")
        what = a.get("what")
        if what in ("service_run", "service_create", "service_enable"):
            unit = _unit_name(o.get("unit"))
            if unit is None:
                if what == "service_run":
                    runs_without_unit.append(float((a.get("when") or {}).get("t") or 0))
                continue
            kind = "timer" if unit.endswith(".timer") else "unit"
            if kind == "unit" and not (unit.endswith((".service", ".scope")) and _live(unit)):
                continue
            prev = out.get(f"{kind}:{unit}")
            made = what in ("service_run", "service_create")
            if prev is None or (prev["certainty"] != actionlog.STRONG and sure == actionlog.STRONG) or \
                    (made and not prev.get("made")):
                out[f"{kind}:{unit}"] = {"kind": kind, "unit": unit, "certainty": sure,
                                         "made": made or bool((prev or {}).get("made"))}
        elif what == "task_create" and str(o.get("path") or "").startswith("/etc/cron.d/"):
            out[f"task:{o['path']}"] = {"kind": "task", "path": o["path"], "certainty": sure}
        elif str(o.get("path") or "") in SHARED_TASKS:
            notes.append(tr("it changed {path}, which others use too: Arx does not move it; look at it (arx users "
                            "actions {name})", path=printable(o["path"]), name=printable(name)))
    for t in runs_without_unit:   # systemd-run without --unit: its transient unit, by when it was born (weak)
        for unit in _transient_units_near(t):
            out.setdefault(f"unit:{unit}", {"kind": "unit", "unit": unit, "certainty": actionlog.WEAK})
    items = []
    for ident, x in out.items():
        weak = x["certainty"] != actionlog.STRONG
        if x["kind"] == "unit":
            it = _item("unit", ident, tr("freeze the unit {unit} it set running as root", unit=printable(x["unit"])),
                       unit=x["unit"])
        elif x["kind"] == "timer":
            it = _item("timer", ident, tr("stop the timer {unit} it created or enabled", unit=printable(x["unit"])),
                       unit=x["unit"])
        else:
            it = _item("task", ident, tr("move the cron task {path} it created to the vault", path=printable(x["path"])),
                       path=x["path"])
        it["certainty"] = x["certainty"]
        if weak:
            it.update(default=False, text=it["text"] + " · " + tr("weak: only if you name it"))
        if x["kind"] in ("unit", "timer") and _packaged_unit(x["unit"]):
            it.update(default=False, text=it["text"] + " · " + tr("a unit of a package: only if you name it"))
        elif x["kind"] in ("unit", "timer") and not x.get("made"):
            # it only enabled it: the unit may be the company's; who created it is said, and it is not by default
            by, when = _creator_of(x["unit"], name)
            it.update(default=False, text=tr("{unit}: it enabled it; created by {who} on {when}: only if you name it",
                                             unit=printable(x["unit"]), who=printable(by), when=when))
        items.append(it)
    return items


def _creator_of(unit: str, name: str) -> tuple[str, str]:
    """Who created a unit, as the action log says (or the owner and date of its file, or «before Arx»)."""
    from arx.modules import actionlog
    try:
        made = [a for a in actionlog.read(None, what=("service_create", "service_run"))
                if _unit_name((a.get("object") or {}).get("unit")) == unit]
    except Exception:  # noqa: BLE001
        made = []
    if made:
        a = made[0]
        return str((a.get("who") or {}).get("user") or "?"), str((a.get("when") or {}).get("at") or "?")[:10]
    for d in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
        try:
            st = os.lstat(f"{d}/{unit}")
        except OSError:
            continue
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            owner = str(st.st_uid)
        return owner, time.strftime("%Y-%m-%d", time.gmtime(st.st_mtime))
    return tr("someone before Arx"), "?"


def _transient_units_near(t: float, slack: float = 30.0) -> list[str]:
    try:
        names = [n for n in os.listdir(f"{CGROUP_FS}/system.slice") if re.fullmatch(r"run-[a-z0-9]{1,40}\.service", n)]
    except OSError:
        return []
    out = []
    for n in names:
        try:
            born = os.stat(f"{CGROUP_FS}/system.slice/{n}").st_ctime
        except OSError:
            continue
        if t - 5 <= born <= t + slack and _live(n):
            out.append(n)
    return sorted(out)[:8]


def _weak_containers(name: str, have: set) -> list[dict]:
    """Containers the action log gives the account only by closeness: listed, never by default."""
    from arx.modules import actionlog, containers
    try:
        acts = actionlog.read(name, what=("container_start",))
    except Exception:  # noqa: BLE001
        return []
    out = []
    for a in acts:
        cid = str((a.get("object") or {}).get("id") or "")
        if a.get("certainty") == actionlog.STRONG or not re.fullmatch(r"[0-9a-f]{64}", cid) or cid in have:
            continue
        for cg in (f"system.slice/docker-{cid}.scope", f"docker/{cid}"):
            if os.path.isdir(f"{CGROUP_FS}/{cg}") and containers.identify(cg):
                out.append({"id": cid, "name": (a.get("object") or {}).get("container"), "cgroup": cg,
                            "runtime": "docker"})
                have.add(cid)
                break
    return out


# ── what sudo really lets it do ──────────────────────────────────────────────
def _sudo_says(name: str) -> list[dict]:
    """What `sudo -l -U` says the account may run (every way sudo names it: aliases, #uid, %group, includes)."""
    from arx.modules import users
    try:
        out = users.sudo_list(name)
        return users.sudo_grants(out) if out else []
    except Exception:  # noqa: BLE001
        return []


def _grants_text(grants: list[dict]) -> str:
    parts = []
    for g in grants[:4]:
        parts.append(str(g.get("cmd") or g)[:80])
    return "; ".join(parts) + (" …" if len(grants) > 4 else "")


def _sudo_rules_naming(acc: dict, moved: list[str]) -> list[tuple[str, str]]:
    """The rules that name the account in files Arx does not move: by its name, a User_Alias, #uid, %group or %#gid
    (also through @include and @includedir)."""
    from arx.modules import users
    try:
        walk = users.sudoers_lines() or []
    except Exception:  # noqa: BLE001
        return []
    groups = set(_groups_of_acct(acc["name"], acc["gid"]))
    gids = {acc["gid"]}
    try:
        for g, (gid, _m) in users.read_groups().items():
            if g in groups:
                gids.add(gid)
    except Exception:  # noqa: BLE001
        pass
    aliases: dict[str, list[str]] = {}
    rules = []
    for path, line in walk:
        if not isinstance(line, str):
            continue
        st = re.sub(r"\s#(?!\d).*$", "", line.strip())
        if not st or (st.startswith("#") and not re.match(r"#\d", st)) or st.startswith("@include"):
            continue
        if st.startswith("User_Alias"):
            for part in st[len("User_Alias"):].split(":"):
                n, eq, members = part.partition("=")
                if eq:
                    aliases[n.strip()] = [m.strip() for m in members.split(",") if m.strip()]
            continue
        if st.startswith(("Defaults", "Host_Alias", "Cmnd_Alias", "Cmd_Alias", "Runas_Alias")) or "=" not in st:
            continue
        pre = st.split("=", 1)[0].split()
        if len(pre) >= 2:
            rules.append((path, st, [x.strip() for x in pre[0].split(",")]))

    def names(ident: str, depth: int = 0) -> bool:
        ident = ident.lstrip("!")
        if ident in aliases and depth < 8:
            return any(names(x, depth + 1) for x in aliases[ident])
        return ident in (acc["name"], f"#{acc['uid']}") or (ident.startswith("%#") and ident[2:].isdigit()
                                                             and int(ident[2:]) in gids) \
            or (ident.startswith("%") and not ident.startswith("%#") and ident[1:] in groups) or ident == "ALL"
    out = []
    for path, st, who in rules:
        if path in moved or not any(names(w) for w in who):
            continue
        if any(w.startswith("%") for w in who) and not any(w in (acc["name"], f"#{acc['uid']}") or w in aliases
                                                         for w in who):
            continue   # a rule for a group: taking it out of the group is the item (said above)
        out.append((path, st))
    return out[:10]


def _primary_power(name: str, gid: int) -> str | None:
    from arx.modules import users
    power = set(users.GROUP_POWER) | set(_POWER_EXTRA)
    try:
        for g, (ggid, _m) in users.read_groups().items():
            if ggid == gid and g in power:
                return g
    except Exception:  # noqa: BLE001
        pass
    return None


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
    last_admin = _last_admin(name)
    myself = me.get("user") == name or me.get("loginuid") == p.pw_uid or p.pw_uid in (me.get("loginuids") or [])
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
    elif last_admin:   # with lock, keys and groups: never by default for the last administrator
        it.update(danger="last_admin", default=False)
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
    for o in _origins_of(name, me, now):
        ip = o["ip"]
        it = _item("origin", f"origin:{ip}", tr("block {ip}, where it logged in from lately (it expires on its own)",
                                                ip=ip), ip=ip)
        reason = policy.protected_reason({"kind": "auth_bruteforce", "sev": "high", "target": {"ip": ip},
                                          "origin_of": name}, cfg)
        if reason:   # an address Arx never blocks (yours, the server's, a network you trust)
            it.update(available=False, why_not=reason, default=False)
        elif o["shared"]:   # an office or a VPN: the others would be left out
            it.update(default=False, shared=o["shared"],
                      text=it["text"] + " · " + tr("also used by {names}: only if you name it",
                                                   names=", ".join(printable(x) for x in o["shared"][:5])))
        items.append(it)
    for c in _containers_of(name, p.pw_uid):
        items.append(_item("ctr", f"ctr:{c['id'][:12]}", tr("pause the {runtime} container {name} it started, keeping "
                                                             "the image", runtime=c["runtime"],
                                                             name=printable(str(c.get("name") or c["id"][:12]))),
                           cid=c["id"], cgroup=c["cgroup"], why=c["why"]))
    for it in _launched(name, out["notes"]):
        items.append(it)
    for c in _weak_containers(name, {i.get("cid") for i in items if i["kind"] == "ctr"}):
        items.append(_item("ctr", f"ctr:{c['id'][:12]}", tr("pause the {runtime} container {name} it started, keeping "
                                                             "the image", runtime=c["runtime"],
                                                             name=printable(str(c.get("name") or c["id"][:12]))),
                           cid=c["id"], cgroup=c["cgroup"], why="weak", certainty="weak", default=False))
    out["sudo_before"] = _sudo_says(name)
    if out["sudo_before"]:
        out["notes"].append(tr("sudo lets {name} run: {what}", name=printable(name),
                               what=printable(_grants_text(out["sudo_before"]))))
    for path, rule in _sudo_rules_naming(acc, own):
        out["notes"].append(tr("{path} has a rule for {name} that Arx does not edit: {rule}", path=printable(path),
                               name=printable(name), rule=printable(rule)[:160]))
    pg = _primary_power(name, p.pw_gid)
    if pg:
        out["notes"].append(tr("its primary group {group} gives power; Arx does not change it (usermod -g)",
                               group=printable(pg)))
    if os.path.exists(f"{LINGER_DIR}/{name}") and not serves:
        items.append(_item("linger", "linger", tr("stop its user services from starting on their own at boot")))
    if not serves:
        it = _item("kill", "kill", tr("end its processes (after the analysis: never by default)"))
        if myself:
            it["danger"] = "own_session"
        items.append(it)
    if last_admin or myself:
        # the last word: whatever could close its way in is not by default (also a kind added later)
        for i in items:
            if i["default"] and i["kind"] not in ACCESS_SAFE:
                i.update(default=False, danger=i["danger"] or ("last_admin" if last_admin else "self"))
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
    out = [{**i, "accepted": True} if i["danger"] and accept_lockout else i for i in out]
    return sorted(out, key=lambda i: ORDER.get(i["kind"], 99)), problems


# ── applying ─────────────────────────────────────────────────────────────────
def _finding(name: str, item: dict, stamp: str, by: str) -> dict:
    return {"kind": "account_contained", "sev": "high", "fp_key": f"contain|{name}|{stamp}|{item['id']}",
            "detail": tr("containment of {name} ({by}): {what}", name=name, by=by, what=item["text"]),
            "target": {"user": name}}


def _register(finding: dict, revert: dict, intent: str | None = None) -> str:
    """In the block registry (what `arx undo` lists and undoes), by the fingerprint of this item; it takes the place
    of its intention, if there was one."""
    from arx.modules.response import blocking, policy
    blocking.register_block(finding, revert, ttl_min=None, **({"replaces": intent} if intent else {}))
    return policy.fingerprint(finding)


def _intended(finding: dict, revert: dict, do) -> tuple[bool, str | None]:
    """The intention on the disk BEFORE the step (how to undo it, if Arx dies in the middle; reconcile_intents looks at
    it after a restart), then the step, then the registry in its place. (done, fingerprint). Without room on the disk
    for the intention, the step is not done."""
    from arx.modules.response import intents, policy
    intent = policy._intend_block(finding, revert)
    if intent is None:
        return False, None
    try:
        ok = bool(do())
    except Exception:
        intents._drop_intent(intent)
        raise
    if not ok:
        intents._drop_intent(intent)
        return False, None
    return True, _register(finding, revert, intent)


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
        # the sessions that exist now, never the slice (a login born later must not be born frozen)
        rv = {"tool": "user_freeze", "uid": uid, "scopes": actuators.REGISTRY["user_freeze"].scopes_of(uid)}
        if not rv["scopes"] and not item.get("outside"):
            res.update(ok=True, done=tr("it has no session now: nothing to freeze"))
            return res
        already = actuators.REGISTRY["user_freeze"].applied({}, rv)[0] is True
        fps = []
        if already:                 # frozen before (by someone else): thawing it is not ours to do
            ok = True
        else:
            ok, fp = _intended(f, rv, lambda: actuators.REGISTRY["user_freeze"].apply(rv))
            if fp:
                fps.append(fp)
        for exe, procs in (item.get("outside") or {}).items():
            pids = [int(p) for p, _b in procs if not _stopped_now(int(p))]   # what was already stopped stays so
            births = {str(p): b for p, b in procs if isinstance(b, int)}
            if not pids:
                continue
            f2 = dict(f, fp_key=f"{f['fp_key']}|{exe}")
            done2, fp2 = _intended(f2, {"tool": "sigstop", "pids": pids, "exe": exe, "births": births},
                                   lambda pids=pids: [p for p in pids if _stop(p, births.get(str(p)))])
            if fp2:
                ok = True
                fps.append(fp2)
        res.update(ok=ok, undo=fps, done=tr("frozen: nothing it runs moves until it is thawed (arx undo)"))
    elif k == "lock":
        # checked again now: between the plan and this, another administrator may have been contained
        if _last_admin(name) and not item.get("accepted"):
            res.update(ok=False, done=tr(DANGER["last_admin"]) + " · " + tr("not locked (name it with "
                                                                              "--accept-lockout)"))
            return res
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
        ok, fp = _intended(f, rv, lambda: actuators.REGISTRY["gpasswd"].apply(rv))
        res.update(ok=ok, undo=[fp] if fp else None, done=tr("out of {group}", group=item["group"]))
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
        from arx.modules.response import blocking
        had = any(str((b.get("revert") or {}).get("ip") or "") == item["ip"] for b in blocking._load_blocks())
        msg = accounts_lock._block_origin(item["ip"], name, cfg)
        # lifted by --undo on its own (also without the lock); one that was already there before stays
        res.update(ok=bool(msg), done=msg or "", undo=[f"ip:{item['ip']}"] if msg and not had else None)
    elif k == "ctr":
        rv = {"tool": "ctr_freeze", "cid": item["cid"], "cgroup": item["cgroup"]}
        from arx.modules.response import freezer
        if _frozen_now(item["cgroup"]):     # paused before: unpausing it is not ours to do
            res.update(ok=True, done=tr("it was already paused"))
            return res
        ok, fp = _intended(f, rv, lambda: freezer._freeze_container(item["cgroup"], True))
        res.update(ok=ok, undo=[fp] if fp else None, done=tr("paused"))
    elif k == "unit":
        rv = {"tool": "unit_freeze", "unit": item["unit"]}
        if actuators.REGISTRY["unit_freeze"].applied({}, rv)[0] is True:
            res.update(ok=True, done=tr("it was already frozen"))
            return res
        ok, fp = _intended(f, rv, lambda: actuators.REGISTRY["unit_freeze"].apply(rv))
        res.update(ok=ok, undo=[fp] if fp else None, done=tr("frozen") if ok else
                   tr("could not freeze {unit}", unit=item["unit"]))
    elif k == "timer":
        rv = {"tool": "unit_stop", "unit": item["unit"]}
        ok, fp = _intended(f, rv, lambda: actuators.REGISTRY["unit_stop"].apply(rv))
        res.update(ok=ok, undo=[fp] if fp else None, done=tr("stopped") if ok else
                   tr("could not stop {unit}", unit=item["unit"]))
    elif k == "task":
        kept = quarantine.quarantine_file(item["path"], restorable=True, persistence=True)
        ok = bool(kept)
        res.update(ok=ok, undo=[f"quarantine:{os.path.basename(str(kept))}"] if ok else None,
                   done=tr("{path} is in the vault", path=item["path"]) if ok else
                   tr("could not move {path}", path=item["path"]))
    elif k == "linger":
        rv = {"tool": "linger", "user": name, "uid": uid}
        ok, fp = _intended(f, rv, lambda: actuators.REGISTRY["linger"].apply(rv))
        res.update(ok=ok, undo=[fp] if fp else None, done=tr("linger off"))
    elif k == "kill":
        closed, alive = accounts_lock._close_sessions(uid)
        res.update(ok=not alive, done=tr("{n} process(es) ended, {m} still alive", n=len(closed), m=len(alive)))
    return res


def _stopped_now(pid: int, proc: str = "/proc") -> bool:
    """Is that process stopped already (a job suspended, or stopped by someone else)?"""
    raw = _read_small(f"{proc}/{pid}/stat", 1024)
    try:
        return raw.rsplit(")", 1)[1].split()[0] in ("T", "t")
    except IndexError:
        return False


def _frozen_now(cgroup: str) -> bool:
    return _read_small(f"{CGROUP_FS}/{cgroup}/cgroup.freeze", 8).strip() == "1"


def _stop(pid: int, birth) -> bool:
    import signal
    from arx.modules.response import _base
    return bool(_base._signal(pid, signal.SIGSTOP, **({"birth": birth} if isinstance(birth, int) else {})))


def apply(pl: dict, items: list[dict], by: str, cfg: dict | None = None, now: float | None = None) -> dict:
    """Do the chosen items, in order; each one goes to `arx undo`. Before each step its intention is written, and its
    result after it, so `--undo` knows what was done even if the order dies half way. A second containment adds to
    the first one. The report says what was done and what was not, and what sudo still lets the account do."""
    now = _now() if now is None else now
    name, uid = pl["user"], pl["uid"]
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    d = load()
    rec = d.get(name) if isinstance(d.get(name), dict) and d[name].get("uid") == uid else None
    rec = rec or {"at": now, "by": by, "uid": uid, "stamp": stamp, "items": []}
    rec.update(last=now, last_by=by)
    d[name] = rec
    done = []
    for item in items:
        entry = {"id": item["id"], "text": item["text"], "ok": None, "undo": None, "done": "…", "stamp": stamp,
                 "expect": _expected(name, item, stamp, by)}
        rec["items"].append(entry)
        _save(d)                         # the intention, before the step
        try:
            got = _apply_one(name, uid, item, stamp, by, cfg)
        except Exception as e:  # noqa: BLE001 - one item failing never stops the others
            got = {"id": item["id"], "text": item["text"], "ok": False, "done": type(e).__name__, "undo": None}
        entry.update({k: got.get(k) for k in ("ok", "undo", "done")})
        done.append(got)
        _save(d)                         # and what came of it
    if any(x["ok"] for x in done if x["id"].startswith(("group:", "sudoers:", "lock"))):
        _refresh_gate()
    if pl.get("sudo_before") and any(x["ok"] for x in done if x["id"].startswith(("group:", "sudoers:"))):
        left = _sudo_says(name)
        if left:   # never say it is gone while sudo still lets it
            done.append({"id": "sudo", "text": "", "ok": False,
                         "done": tr("sudo still lets {name} run: {what} (the lock keeps it from using it)",
                                    name=name, what=_grants_text(left))})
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


def _expected(name: str, item: dict, stamp: str, by: str) -> dict:
    """What a step leaves behind if it gets done, to find it after a cut: the fingerprints it registers, and for the
    rest, what to look at (the path, the address)."""
    from arx.modules.response import policy
    f = _finding(name, item, stamp, by)
    fps = [policy.fingerprint(f)]
    for exe in (item.get("outside") or {}):
        fps.append(policy.fingerprint(dict(f, fp_key=f"{f['fp_key']}|{exe}")))
    return {"fps": fps, **({"path": item["path"]} if item.get("path") else {}),
            **({"ip": item["ip"]} if item.get("ip") else {})}


def _settle_cut(name: str, it: dict, by: str) -> tuple[bool | None, str]:
    """A step whose result never got written (the order died after its intention): what the real state says. (True:
    undone or nothing had been done; None: it cannot be told, it stays in the record, said)."""
    from arx.modules.response import accounts_lock, blocking, intents, quarantine
    try:
        intents.reconcile_intents()      # an intention of a step that was done becomes its block, or goes
    except Exception as _err:  # noqa: BLE001
        from arx.modules import vitals
        vitals.swallowed("contain._settle_cut", _err)
    exp = it.get("expect") or {}
    blocks = {b.get("fp"): b for b in blocking._load_blocks()}
    hits = [fp for fp in exp.get("fps") or [] if fp in blocks]
    if hits:
        msgs = [blocking.unblock(fp, by=by, exact=True) for fp in hits]
        return all(ok for ok, _m in msgs), "; ".join(m for _ok, m in msgs)
    kind = it["id"].split(":", 1)[0]
    if kind == "lock":
        st = accounts_lock._shadow_state(name)
        if st is None:
            return None, tr("its lock could not be checked: look at it (arx undo)")
        if st[0]:
            msg = accounts_lock.unlock_account(name) or ""
            return not blocking.revert_failed(msg), msg
        return True, tr("it had not been locked")
    if kind == "origin" and exp.get("ip"):
        ok, msg = blocking.unblock(exp["ip"], by=by)
        return True, msg if ok else tr("its address had not been blocked")
    if kind in ("keys", "sudoers", "task") and exp.get("path"):
        if os.path.lexists(exp["path"]):
            return True, tr("{path} is in its place", path=exp["path"])
        q = _quarantined(exp["path"])
        if q:
            msg = quarantine.restore_quarantined(q) or ""
            return msg.startswith(tr("restored")), msg
        return None, tr("{path} is not in its place and Arx does not find it in the vault: look at arx undo",
                        path=exp["path"])
    if kind in ("sudo_cache", "kill", "window"):
        return True, tr("nothing to undo")
    return True, tr("it had not been done")


def _quarantined(path: str) -> str | None:
    """The newest copy of `path` in the vault (its quarantine id), or None."""
    from arx.modules.response import quarantine
    try:
        entries = quarantine.list_quarantine()
    except Exception:  # noqa: BLE001
        return None
    mine = [e for e in entries or [] if e.get("origin") == path and not e.get("hash_only")]
    mine.sort(key=lambda e: str(e.get("at") or ""))
    return str(mine[-1].get("id")) if mine and mine[-1].get("id") else None


def undo_all(name: str, by: str) -> list[tuple[str, bool, str]]:
    """Put back what is still in force of the containments of `name`. A sudoers file comes back only if sudo still
    parses with it; what could not be undone stays in the record (another --undo tries it again)."""
    from arx.modules.response import accounts_lock, blocking, quarantine
    d = load()
    rec = d.get(name)
    out = []
    if not rec:
        return out
    left = []
    for it in reversed(rec.get("items") or []):
        if it.get("ok") is None:     # an intention without its result: the real state decides
            ok, msg = _settle_cut(name, it, by)
            out.append((it["id"], bool(ok), msg))
            if not ok:
                left.append(it)
            continue
        undos = [u for u in it.get("undo") or [] if u]
        failed = []
        for u in undos:
            if u.startswith("user:"):
                msg = accounts_lock.unlock_account(name) or ""
                ok = not blocking.revert_failed(msg)
            elif u.startswith("quarantine:"):
                msg = quarantine.restore_quarantined(u.split(":", 1)[1]) or ""
                ok = msg.startswith(tr("restored"))
                if ok and it["id"].startswith("sudoers:") and runcmd.tool("visudo") and not _run(["visudo", "-c"])[0]:
                    # sudo would not parse with it back (something it named is gone): to the vault again, said
                    path = it["id"].split(":", 1)[1]
                    kept = quarantine.quarantine_file(path, restorable=True, persistence=True)
                    ok = False
                    msg = tr("{path} would break sudo now: it stays in the vault", path=path)
                    if kept:
                        u = f"quarantine:{os.path.basename(str(kept))}"
            elif u.startswith("ip:"):
                ok, msg = blocking.unblock(u.split(":", 1)[1], by=by)
            else:
                ok, msg = blocking.unblock(u, by=by, exact=True)
            out.append((it["id"], ok, msg))
            if not ok:
                failed.append(u)
        if failed:
            left.append({**it, "undo": failed})
    if left:
        rec["items"] = list(reversed(left))
        d[name] = rec
    else:
        d.pop(name, None)
    _save(d)
    from arx.modules.response import _base
    _base.record({"kind": "account_released", "sev": "med", "detail": tr("containment of {name} undone by {by}",
                                                                        name=name, by=by) +
                  ("; " + tr("{n} item(s) could not be undone and stay in the record", n=len(left)) if left else ""),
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
    bind(who if isinstance(who, str) else None)
    rep = apply(pl, todo, who if isinstance(who, str) else "root", cfg)
    for d in rep["done"]:
        print(("  ✓ " if d["ok"] else "  ⚠ ") + f"{d['id']}: {printable(str(d.get('done') or ''))}")
    print(tr("\n  Undo an item:  arx undo  ·  undo all of it:  arx users contain {name} --undo",
             name=printable(name)))
    return 0 if all(d["ok"] for d in rep["done"]) else 1


CHAT_KIND = {"window": N_("close its change window"), "freeze": N_("freeze its sessions"),
             "unit": N_("freeze units it set running as root"), "timer": N_("stop timers it made"),
             "ctr": N_("pause its containers"), "lock": N_("lock the account"), "keys": N_("its SSH keys to the vault"),
             "group": N_("out of groups with power"), "sudoers": N_("its sudo rules to the vault"),
             "task": N_("cron tasks it made to the vault"), "sudo_cache": N_("forget its cached sudo"),
             "origin": N_("block where it logged in from"), "linger": N_("linger off"),
             "kill": N_("end its processes")}


def _chat_lines(items: list[dict], marks: bool = True) -> list[str]:
    """The plan as the chat shows it: what kind of thing and how many, never an address, a fingerprint, a path or a
    process (a chat is not the server)."""
    by: dict = {}
    for i in items:
        by.setdefault(i["kind"], []).append(i)
    out = []
    for kind in KINDS:
        its = by.get(kind) or []
        if not its:
            continue
        on = sum(1 for i in its if i["available"] and i["default"])
        mark = ("[x] " if on else "[ ] ") if marks else ""
        n = f" ({len(its)})" if len(its) > 1 else ""
        line = f"{mark}{tr(CHAT_KIND[kind])}{n}"
        danger = next((i["danger"] for i in its if i["danger"]), None)
        if danger:
            line += " · ⚠ " + tr(DANGER[danger])
        out.append(line)
    return out


def telegram(name: str, code: str | None, by: str, cfg: dict | None = None, not_mine: bool = False) -> str:
    """`/contain <account>`: the plan; with the code (checked by the caller), the default items applied. Who asks is
    the Arx account bound to the chat, as the server knows it: its own accounts are said and never by default; if Arx
    knows none, it asks (`notmine` says that one is not)."""
    account = by.partition(":")[2] if by.startswith("telegram:") else (None if by == "telegram" else by)
    me = chat_requester(account)
    pl = plan(name, cfg, me=me)
    if pl.get("refusal"):
        return preview_text(pl)
    ask = "" if me["bound"] or not_mine else "\n" + tr(
        "Arx does not know which accounts of this server are yours (none bound to your Arx account). If {name} is not "
        "yours, add  notmine  at the end:  /contain {name} <code> notmine", name=name)
    if code is None:
        head = tr("▸ Arx: containing {name} would do this (nothing has been changed):", name=printable(name))
        return "\n".join([head] + _chat_lines(pl["items"]) + ["", tr(
            "[x] is applied with  /contain {name} <code>  (the code of your authenticator). The details, choosing items "
            "and what could lock you out, only on the server:  arx users contain {name}", name=name)]) + ask
    if (cfg or {}).get("observe_only"):
        return tr("Arx is in its test mode (observe_only): it applies nothing.")
    if ask:
        return tr("Nothing was changed.") + ask
    todo, _problems = chosen(pl, None)
    rep = apply(pl, todo, by, cfg)
    ok = [x for x in rep["done"] if x["ok"]]
    bad = [x for x in rep["done"] if not x["ok"]]
    kinds = {i["id"]: i for i in todo}
    lines = [tr("Account {name} contained:", name=name)]
    lines += ["✓ " + x for x in _chat_lines([kinds[d["id"]] for d in ok if d["id"] in kinds], marks=False)]
    lines += ["⚠ " + x for x in _chat_lines([kinds[d["id"]] for d in bad if d["id"] in kinds], marks=False)]
    if any(d["id"] == "sudo" for d in bad):
        lines.append("⚠ " + tr("sudo still lets it run something: the lock keeps it from using it"))
    lines.append(tr("The details and how to undo it, on the server:  arx users contain {name} --undo", name=name))
    return "\n".join(lines)
