"""Arx · revert — undo what an account did, item by item, after seeing the list (0.1.3, F4; internal design in
DevelopDocs/coord/0.1.3-diseno-f4.md).

`arx users revert <account>` lists what the action log says the account did and how each thing would be undone, and
changes nothing; with `--apply` (an Arx account with «decide», its key and its code) it does what is marked, item by
item. Only what is attributed with certainty is marked; a weak line is shown with its reason and is done only if it is
named. Before each item, the state of now is compared with the one the action left: if someone changed it since, it
is said and not marked, and it is checked again right before it is done. What is touched is first copied to the vault
(a forensic snapshot), and every step goes to `arx undo`; `--undo` puts back what was reverted. Packages are changed
only with the package manager, after simulating it: what else it would take is said, and then it is not marked.
"""
from __future__ import annotations

import calendar
import hashlib
import json
import os
import pwd
import re
import time
from datetime import datetime

from arx import config, obstime, runcmd
from arx import i18n
from arx.i18n import N_, tr
from arx.redact import printable

STATE = "reverted.json"
NAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,127}$")
VER_RE = re.compile(r"^[A-Za-z0-9.+~:_-]{1,64}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|socket|timer|path|mount|target)$")
CONTEXT_ONLY = frozenset({"container_cmd", "service_cmd", "service_run", "sudo", "su", "loginuid_change", "many",
                          "account_lock", "account_unlock", "ssh_out"})
NEVER_DEFAULT = N_("only if you name it")
WARN = {"changed_since": N_("changed since by {who}: reverting it would undo that too"),
        "weak": N_("weak: {why}"),
        "package_file": N_("a file a package installed"),
        "arx": N_("written by Arx itself"),
        "drags": N_("the package manager would also take: {pkgs}"),
        "needed_by": N_("other packages need it: {pkgs}"),
        "no_copy": N_("there is no copy of how it was (a file with a secret is kept only by its hash)"),
        "last_admin": N_("it would leave nobody who administers and can get in"),
        "not_available": N_("the version {version} is no longer in the repositories"),
        "still_active": N_("the account is not contained: what is undone it can do again (arx users contain {name})")}


def _now() -> float:
    return time.time()


def _state_path():
    return config.state_dir() / STATE


def load() -> dict:
    d = config.read_json(_state_path(), {})
    return d if isinstance(d, dict) else {}


def _save(d: dict) -> None:
    config.write_json(_state_path(), d)


def _run(argv: list[str], timeout: int = 60) -> tuple[bool, str]:
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=timeout,
                       env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND": "noninteractive"})
    except Exception as e:  # noqa: BLE001 - a tool that does not answer: not done
        return False, type(e).__name__
    return r.returncode == 0, ((r.stdout or "") + (r.stderr or ""))[-4000:]


# ── the state of now, against what the action left ───────────────────────────
def _sha_now(path: str) -> str | None:
    from arx.modules import safepath
    got = safepath.open_regular(path, strict=False)
    if got is None:
        return None
    fd, _st = got
    try:
        h = hashlib.sha256()
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                return h.hexdigest()
            h.update(b)
    except OSError:
        return None
    finally:
        os.close(fd)


def _exists(path: str) -> bool:
    return os.path.lexists(path)


def _pkg_version(package: str) -> str | None:
    from arx.modules import pkgdb
    try:
        return pkgdb.installed_versions().get(package)
    except Exception:  # noqa: BLE001
        return None


def _keys_now(path: str) -> set:
    from arx.modules import actionlog
    from arx.modules import safepath
    got = safepath.open_regular(path, strict=False)
    if got is None:
        return set()
    fd, _st = got
    try:
        data = os.read(fd, 1 << 20)
    except OSError:
        data = b""
    finally:
        os.close(fd)
    return set(actionlog._key_fps(data))


def _unit_enabled(unit: str) -> str | None:
    ok, out = _run(["systemctl", "is-enabled", unit], timeout=15)
    return out.strip().split("\n")[-1] if out else None


def still_as_left(a: dict) -> bool | None:
    """Is the object as this action left it? True, False (someone changed it since), None (cannot be told)."""
    what, o = a.get("what"), a.get("object") or {}
    path = str(o.get("path") or "")
    if what in ("file_write", "file_create", "task_create", "task_change", "service_create", "service_change",
                "sudo_change", "exec_file"):
        after = o.get("sha256_after") or o.get("sha256")
        if not after:
            return None
        return _sha_now(path) == after
    if what in ("file_delete", "task_remove", "service_remove"):
        return not _exists(path)
    if what == "ssh_key_add":
        return o.get("fingerprint") in _keys_now(path)
    if what == "ssh_key_remove":
        return o.get("fingerprint") not in _keys_now(path)
    if what in ("package_install", "package_upgrade", "package_downgrade"):
        return _pkg_version(str(o.get("package"))) == o.get("version")
    if what == "package_remove":
        return _pkg_version(str(o.get("package"))) is None
    if what in ("service_enable", "service_disable", "service_mask"):
        want = {"service_enable": "enabled", "service_disable": "disabled", "service_mask": "masked"}[what]
        got = _unit_enabled(str(o.get("unit")))
        return None if got is None else got == want
    if what == "account_create":
        try:
            return pwd.getpwnam(str(o.get("account"))).pw_uid == o.get("uid")
        except KeyError:
            return False
    if what in ("group_add", "group_remove"):
        from arx.modules import users
        members = (users.read_groups().get(str(o.get("group"))) or (None, []))[1]
        inside = str(o.get("account")) in members
        return inside if what == "group_add" else not inside
    return None


def _changed_by(a: dict, later: list[dict]) -> str | None:
    """Who the action log says touched the same object after this action (another account, or the same)."""
    key = _object_key(a)
    for b in later:
        if _object_key(b) == key:
            return str((b.get("who") or {}).get("user") or "?")
    return None


def _object_key(a: dict) -> str:
    o = a.get("object") or {}
    for k in ("path", "package", "unit", "account", "port", "id"):
        if o.get(k):
            return f"{k}:{o[k]}" + (f"|{o.get('group')}" if k == "account" and o.get("group") else "")
    return json.dumps(o, sort_keys=True)[:200]


# ── the plan ─────────────────────────────────────────────────────────────────
def _item_id(a: dict) -> str:
    """By the number of its line in the chain (the same in the plan and when it is applied, in any process)."""
    seq = (a.get("logchain") or {}).get("seq")
    if type(seq) is int:
        return f"a{seq}"
    return "h" + hashlib.sha256(json.dumps(a, sort_keys=True, default=str).encode()).hexdigest()[:10]


def _undo_text(a: dict) -> str | None:
    u, o = a.get("undo") or {}, a.get("object") or {}
    op = u.get("op")
    p = printable(str(o.get("path") or u.get("path") or ""))
    return {
        "quarantine": lambda: tr("move {path} to the vault", path=p),
        "restore": lambda: tr("put {path} back as it was before", path=p),
        "remove_key": lambda: tr("take the key {fp} out of {path}", fp=printable(str(u.get("fingerprint"))), path=p),
        "add_key": lambda: tr("put the key {fp} back in {path}", fp=printable(str(u.get("fingerprint"))), path=p),
        "disable": lambda: tr("disable {unit}", unit=printable(str(u.get("unit")))),
        "enable": lambda: tr("enable {unit} again", unit=printable(str(u.get("unit")))),
        "unmask": lambda: tr("unmask {unit}", unit=printable(str(u.get("unit")))),
        "disable_quarantine": lambda: tr("stop and disable {unit}, its file to the vault",
                                         unit=printable(str(u.get("unit")))),
        "remove": lambda: tr("remove the package {pkg} with the package manager", pkg=printable(str(u.get("package")))),
        "reinstall": lambda: tr("install the package {pkg} {ver} again", pkg=printable(str(u.get("package"))),
                                ver=printable(str(u.get("version")))),
        "install_version": lambda: tr("put the package {pkg} back to {ver}", pkg=printable(str(u.get("package"))),
                                      ver=printable(str(u.get("version")))),
        "lock_account": lambda: (tr("lock the account {name}: its password was changed and the one before cannot be "
                                    "put back (give it a new one)", name=printable(str(u.get("account"))))
                                 if u.get("password") else tr("lock the account {name}",
                                                              name=printable(str(u.get("account"))))),
        "group_remove": lambda: tr("take {name} out of the group {group}", name=printable(str(u.get("account"))),
                                   group=printable(str(u.get("group")))),
        "group_add": lambda: tr("put {name} back in the group {group}", name=printable(str(u.get("account"))),
                                group=printable(str(u.get("group")))),
        "set_account": lambda: tr("put the account {name} back as it was (uid, group, home, shell)",
                                  name=printable(str(u.get("account")))),
        "restore_account": lambda: tr("create the account {name} again, locked", name=printable(str(u.get("account")))),
        "stop_and_block": lambda: tr("stop what listens on port {port} (its program to the vault first) and block the "
                                     "port", port=u.get("port")),
        "stop_container": lambda: tr("stop the container {id}, keeping its image", id=str(u.get("id"))[:12]),
    }.get(op, lambda: None)()


PROTECTED_NAMES = frozenset({"openssh-server", "openssh", "sudo", "systemd", "arx"})
ACCESS_UNITS = re.compile(r"^(?:ssh|sshd|openssh|systemd-networkd|systemd-resolved|NetworkManager|networking|"
                          r"network|wpa_supplicant|wireguard|wg-quick@|openvpn|tailscaled|arx)[^/]*\.(?:service|socket)$")


def _home(name: str) -> str | None:
    try:
        return pwd.getpwnam(name).pw_dir.rstrip("/")
    except KeyError:
        return None


def _scope(it: dict, name: str) -> tuple[str, str | None]:
    """(own | others | system, who else it affects): only what touches the access and the persistence of the account
    investigated itself is its own; another account's key, group, password or lock is someone else's; a package, a
    unit, sudoers or a file of the system is the system's."""
    from arx.modules import sessexec
    u, o = it["undo"], it["object"]
    op = u.get("op")
    path = str(o.get("path") or u.get("path") or "")
    home = _home(name)
    mine = bool(home) and (path == home or path.startswith(home + "/"))
    acct = str(u.get("account") or o.get("account") or "")
    if op in ("remove_key", "add_key"):
        if mine:
            return "own", None
        owner = _path_owner(path)
        return "others", owner
    if op in ("lock_account", "group_add", "group_remove", "set_account", "restore_account"):
        return ("own", None) if acct == name else ("others", acct or None)
    if op in ("quarantine", "restore"):
        if mine or path.startswith(sessexec.DROP_ZONES) or path == f"/var/spool/cron/crontabs/{name}" or \
                path == f"/var/spool/cron/{name}":
            return "own", None
        return "system", None
    if op in ("disable", "enable", "unmask", "disable_quarantine"):
        return ("own", None) if mine else ("system", None)
    if op == "stop_and_block":
        euid = (it["last"].get("who") or {}).get("euid")
        try:
            own_uid = pwd.getpwnam(name).pw_uid
        except KeyError:
            own_uid = None
        return ("own", None) if euid is not None and euid == own_uid else ("system", None)
    if op == "stop_container":
        return "own", None
    return "system", None      # packages and the rest


def _path_owner(path: str) -> str | None:
    try:
        return pwd.getpwuid(os.lstat(path).st_uid).pw_name
    except (OSError, KeyError):
        for e in pwd.getpwall():
            if e.pw_dir and path.startswith(e.pw_dir.rstrip("/") + "/"):
                return e.pw_name
    return None


def _state_token(it: dict) -> str | None:
    """What the object is now, to know right before the step whether it changed since the plan."""
    u, o = it["undo"], it["object"]
    path = str(o.get("path") or u.get("path") or "")
    op = u.get("op")
    if op in ("quarantine", "restore", "disable_quarantine"):
        return f"sha:{_sha_now(path)}" if _exists(path) else "absent"
    if op in ("remove_key", "add_key"):
        return "keys:" + ",".join(sorted(_keys_now(path)))
    if op in ("remove", "reinstall", "install_version"):
        return f"ver:{_pkg_version(str(u.get('package')))}"
    if op in ("disable", "enable", "unmask"):
        return f"unit:{_unit_enabled(str(u.get('unit')))}"
    if op in ("group_add", "group_remove"):
        from arx.modules import users
        members = (users.read_groups().get(str(u.get("group"))) or (None, []))[1]
        return f"in:{str(u.get('account')) in members}"
    if op in ("lock_account", "set_account", "restore_account"):
        try:
            p = pwd.getpwnam(str(u.get("account")))
            return f"acct:{p.pw_uid}:{p.pw_gid}:{p.pw_dir}:{p.pw_shell}"
        except KeyError:
            return "acct:none"
    return None


def plan(name: str, since: float | None = None, cfg: dict | None = None, now: float | None = None) -> dict:
    """What reverting what `name` did would do, item by item. Changes nothing. Marked: only what touches the access
    and the persistence of that account itself, with a strong proof, still as it left it. Someone else's (a key,
    a group, a password, a lock) or the system's (a package, a unit, sudoers) is shown with its consequence and is
    chosen by its id with --accept-others or --accept-system."""
    from arx.modules import actionlog
    now = _now() if now is None else now
    out = {"user": name, "items": [], "notes": [], "refusal": None}
    if not NAME_RE.fullmatch(name or ""):
        out["refusal"] = tr("that is not an account name")
        return out
    acts = []
    for a in actionlog.read(name, since=since):
        if a.get("what") == "password_change" and not a.get("undo"):
            # Arx never copies shadow: the password of before cannot be put back; the one of now is locked (the
            # account needs a new one), and it is said
            a = {**a, "undo": {"op": "lock_account", "account": (a.get("object") or {}).get("account"),
                               "password": True}}
        if a.get("what") not in CONTEXT_ONLY and a.get("undo"):
            acts.append(a)
    every = actionlog.read(None, since=since)
    done = {x["id"] for x in (load().get(name) or {}).get("items") or [] if x.get("ok")}
    groups: dict = {}
    for a in acts:
        groups.setdefault(_object_key(a), []).append(a)
    for key, hist in groups.items():
        first, last = hist[0], hist[-1]
        ident = _item_id(last)
        if ident in done:
            continue
        text = _undo_text(first) or ""
        if not text:
            continue
        t_last = float((last.get("when") or {}).get("t") or 0)
        later = [b for b in every if float((b.get("when") or {}).get("t") or 0) > t_last
                 and (b.get("who") or {}).get("user") != name]
        it = {"id": ident, "what": first.get("what"), "action": actionlog.describe(last), "undo": dict(first["undo"]),
              "object": dict(first.get("object") or {}), "certainty": last.get("certainty"),
              "why": list(last.get("why") or []), "text": text, "default": True, "available": True,
              "why_not": None, "warnings": [], "history": len(hist), "last": dict(last), "top": False}
        it["scope"], it["affects"] = _scope(it, name)
        if last.get("certainty") != actionlog.STRONG:
            it["default"] = False
            it["warnings"].append(tr("weak: {why}", why=actionlog.reasons(last)))
        by = _changed_by(last, later)
        left = still_as_left(last)
        if by is not None or left is False:
            it["default"] = False
            it["warnings"].append(tr("changed since by {who}: reverting it would undo that too",
                                     who=printable(by or tr("someone without a record"))))
        if it["scope"] == "others":
            it["default"] = False
            it["needs"] = "others"
            it["warnings"].insert(0, tr("it affects another account, {who}: choose it with --accept-others",
                                        who=printable(str(it["affects"] or "?"))))
            if it["undo"].get("op") == "remove_key":   # a key on another's file: also a way back in
                it["top"] = True
                it["warnings"].insert(0, tr("a key it added to another account is also a way to come back"))
        elif it["scope"] == "system":
            it["default"] = False
            it["needs"] = "system"
            it["warnings"].insert(0, tr("it changes the system: choose it with --accept-system"))
        _more_cares(it, name)
        it["seen"] = _state_token(it)
        out["items"].append(it)
    out["items"].sort(key=lambda i: (not i["top"],))
    # K2: what the marked items would leave TOGETHER, not each one with the doors of now
    marked = [i for i in out["items"] if i["default"] and isinstance(i.get("_eff"), dict)]
    if marked and _leaves_nobody(name, _merge_after(i["_eff"] for i in marked), since):
        for i in marked:
            i.update(default=False, danger="last_admin")
            i["warnings"].append(tr("together with the rest of the plan it could leave nobody who administers and can "
                                    "get in: only with --accept-lockout"))
    try:
        from arx.modules import contain
        if name not in contain.load():
            out["notes"].append(tr("the account is not contained: what is undone it can do again (arx users contain "
                                   "{name})", name=printable(name)))
    except Exception:  # noqa: BLE001
        pass
    return out


ADMIN_OPS = frozenset({"lock_account", "group_remove", "remove_key", "set_account", "restore", "disable_quarantine",
                       "disable"})


def _more_cares(it: dict, name: str) -> None:
    """What the person has to know before choosing it."""
    from arx.modules import actionlog
    u, o = it["undo"], it["object"]
    op = u.get("op")
    path = str(o.get("path") or u.get("path") or "")
    if path and op in ("quarantine", "restore", "disable_quarantine"):
        if actionlog._packaged(path):
            it["default"] = False
            it["warnings"].append(tr(WARN["package_file"]))
        if (it["last"].get("who") or {}).get("arx"):
            it["default"] = False
            it["warnings"].append(tr(WARN["arx"]))
    if op == "restore" and not actionlog.blob(u.get("blob")):
        it.update(available=False, why_not=tr(WARN["no_copy"]), default=False)
    if op == "add_key" and not actionlog.blob(u.get("blob")):
        it.update(available=False, why_not=tr(WARN["no_copy"]), default=False)
    if op in ("remove", "reinstall", "install_version"):
        pkg = str(u.get("package") or "")
        why = _pkg_never(u)
        if why:
            it.update(available=False, why_not=why, default=False)
        else:
            sim = _simulate(u)
            if sim is None:
                it.update(available=False, why_not=tr("the version {version} is no longer in the repositories",
                                                      version=printable(str(u.get("version")))), default=False)
            else:
                drags, needed = sim["drags"], sim["needed"]
                it["transaction"] = sim["set"]
                if needed:
                    it["warnings"].append(tr("other packages need it: {pkgs}", pkgs=", ".join(needed[:8])))
                if drags:
                    it["warnings"].append(tr("the package manager would also take: {pkgs}", pkgs=", ".join(drags[:8])))
                it["disk"] = sim.get("disk", 0)
        it["default"] = False if not pkg else it["default"]
    if op in ("disable", "enable", "unmask", "disable_quarantine"):
        unit = str(u.get("unit") or "")
        if ACCESS_UNITS.match(unit):
            it["warnings"].append(tr("{unit} is how people get into this server: choose it with --accept-system",
                                     unit=printable(unit)))
            it["default"] = False
        deps = _reverse_deps(unit)
        if deps:
            it["warnings"].append(tr("these need it: {units}", units=", ".join(deps[:8])))
            it["default"] = False
    eff = _access_effect(u, path)
    it["_eff"] = eff
    it["access"] = sorted(eff) if isinstance(eff, dict) else eff
    if eff == "unknown":   # K2: what decides who gets in cannot be computed ahead
        it["default"] = False
        it["danger"] = "last_admin"
        it["warnings"].append(tr("it changes what decides who can get in, and that cannot be computed ahead: only with "
                                 "--accept-lockout"))
    elif eff and _would_leave_no_admin(u, name, path):
        it["default"] = False
        it["danger"] = "last_admin"
        it["warnings"].append(tr("it could leave nobody who administers and can get in: only with --accept-lockout"))


# what decides who gets in: a step on it cannot be computed ahead, so it asks --accept-lockout (K2)
LOCKOUT_PATHS = re.compile(r"^/(?:etc/ssh/(?:sshd_config(?:\.d/.*)?|[^/]*ca[^/]*|[^/]*principals[^/]*)|etc/pam\.d/.*|"
                           r"etc/pam\.conf|(?:usr/)?lib(?:64)?/(?:[^/]+/)?security/[^/]+|etc/security/.*|"
                           r"etc/nsswitch\.conf|etc/sudoers(?:\.d/.*)?|usr/local/etc/sudoers.*|etc/doas\.conf|"
                           r"etc/login\.defs|etc/shells|etc/passwd|etc/group|etc/shadow)$")


def _key_hex(path: str, fingerprint: str) -> str | None:
    """The SHA-256 (hex, as doors keeps it) of the key with that fingerprint in that file, if it is there."""
    import base64
    import hashlib
    from arx.modules import doors
    try:
        with open(path, "rb") as f:
            data = f.read(doors.KEYS_MAX_BYTES)
    except OSError:
        return None
    for raw in data.split(b"\n"):
        k = doors.parse_key_line(raw[:doors.KEY_LINE_PARSE].decode("utf-8", "replace"))
        if not k or k.get("bad"):
            continue
        digest = hashlib.sha256(k["blob"]).digest()
        if fingerprint in (digest.hex(), "SHA256:" + base64.b64encode(digest).decode().rstrip("=")):
            return digest.hex()
    return None


def _access_effect(u: dict, path: str):
    """What this step would do to the ways in, as doors' `after` (a dict), «unknown» if it cannot be computed ahead,
    or None if it does not touch them."""
    from arx.modules import doors
    op = u.get("op")
    acct = str(u.get("account") or "") or (_path_owner(path) or "")
    unit = str(u.get("unit") or "")
    names = _admin_names() if op in ("lock_account", "remove_key", "group_remove") else set()
    if op in ("lock_account", "remove_key", "group_remove") and "*" not in names and acct not in names:
        return None   # taking access from an account that does not administer leaves the doors as they are
    if op == "lock_account":
        return {"locked": {acct}}
    if op == "remove_key":
        fp = _key_hex(path, str(u.get("fingerprint") or ""))
        return {"keys_removed": {(path, fp)}} if fp else "unknown"
    if op == "group_remove":
        return {"groups_removed": {(acct, str(u.get("group") or ""))}}
    if op in ("disable", "disable_quarantine") and (unit in doors.SSH_UNITS
                                                    or unit.startswith(("getty@", "serial-getty@"))):
        return {"units_off": {unit}}
    if op in ("disable", "disable_quarantine") and ACCESS_UNITS.match(unit):
        return "unknown"
    if op in ("restore", "quarantine", "disable_quarantine") and LOCKOUT_PATHS.match(path):
        return "unknown"
    if op == "set_account":
        return "unknown"   # its shell, its home or its expiry: what doors reads of an account changes
    if op == "stop_and_block":
        try:
            port = int(u.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if port == 22 or port in _ssh_ports() or ACCESS_UNITS.match(unit):
            return "unknown"
    return None


def _admin_names() -> set[str]:
    try:
        from arx.modules.response import accounts_lock
        return set(accounts_lock._admin_accounts())
    except Exception:  # noqa: BLE001 - without knowing who administers, every account might
        return {"*"}


def _ssh_ports() -> set[int]:
    try:
        from arx.modules.response import policy
        return set(policy.ssh_ports() or [22])
    except Exception:  # noqa: BLE001
        return {22}


def _merge_after(effects) -> dict:
    out: dict = {}
    for e in effects:
        if isinstance(e, dict):
            for k, v in e.items():
                out.setdefault(k, set()).update(v)
    return out


def _leaves_nobody(name: str, after: dict, since: float | None = None) -> bool:
    """Would the doors that stay after these effects (the whole plan, K2) leave nobody who administers and can still
    get in? Unknown counts as yes."""
    if not after:
        return False
    try:
        from arx.modules import contain, doors
        from arx.modules.response import accounts_lock
        names = set(accounts_lock._admin_accounts())
        since = since if since is not None else contain._incident_start(name)
        res = doors.admins_with_door(since=since, fresh=True, after=after, names=names, **doors.context(since))
        return not any(r["state"] == doors.YES for r in res)
    except Exception:  # noqa: BLE001
        return True


def _would_leave_no_admin(u: dict, name: str, path: str = "") -> bool:
    """Could this step, by itself, close the last way in that administers? (doors, with what it would leave)"""
    eff = _access_effect(u, path)
    if eff is None:
        return False
    return eff == "unknown" or _leaves_nobody(name, _merge_after([eff]))


def _reverse_deps(unit: str) -> list[str]:
    if not unit or not runcmd.tool("systemctl"):
        return []
    ok, out = _run(["systemctl", "list-dependencies", "--reverse", "--plain", "--no-legend", unit], timeout=20)
    if not ok:
        return []
    deps = [ln.strip().lstrip("●○ ").split()[0] for ln in out.split("\n")[1:] if ln.strip()]
    return [d for d in deps if d and d != unit and not d.endswith(".target")][:20]


def _pkg_never(u: dict) -> str | None:
    """Why this package change is never proposed, as the package manager says: an essential, required or important
    package, a protected one, openssh-server, sudo, systemd or Arx; and never going back from a version that came from
    a security repository."""
    pkg = str(u.get("package") or "")
    if pkg in PROTECTED_NAMES or pkg.startswith("arx"):
        return tr("{pkg} is what lets people in or keeps this server running: Arx never removes or downgrades it",
                  pkg=printable(pkg))
    kind = _pkg_kind()
    if kind == "deb":
        ok, out = _run(["dpkg-query", "-W", "-f", "${Essential} ${Priority} ${Protected}", pkg], timeout=15)
        f = out.split() if ok else []
        if "yes" in f[:1] or (len(f) > 1 and f[1] in ("required", "important")) or (len(f) > 2 and f[2] == "yes"):
            return tr("{pkg} is essential, required or protected for the package manager: never removed or "
                      "downgraded", pkg=printable(pkg))
        if u.get("op") == "install_version" and _from_security_deb(pkg):
            return tr("the version of {pkg} it installed came from a security repository: going back is never "
                      "proposed", pkg=printable(pkg))
    elif kind == "rpm":
        if pkg in _dnf_protected():
            return tr("{pkg} is essential, required or protected for the package manager: never removed or "
                      "downgraded", pkg=printable(pkg))
        if u.get("op") == "install_version" and _from_security_rpm(pkg):
            return tr("the version of {pkg} it installed came from a security repository: going back is never "
                      "proposed", pkg=printable(pkg))
    return None


def _from_security_deb(pkg: str) -> bool:
    ok, out = _run(["apt-cache", "policy", pkg], timeout=30)
    if not ok:
        return False
    lines = out.split("\n")
    for i, ln in enumerate(lines):
        if ln.strip().startswith("***"):
            sources = []
            for nxt in lines[i + 1:i + 8]:
                if nxt.strip()[:1].isdigit() and len(nxt) - len(nxt.lstrip()) > 6:
                    sources.append(nxt)
                    if "-security" in nxt or "/security" in nxt:
                        return True
                else:
                    break   # the next version (or the end): its sources are not those of the installed one
            # no longer in any index (a security update already replaced by another): where it came from cannot be
            # said, and going back could be going back from a fix
            if sources and all("/var/lib/dpkg/status" in x for x in sources):
                return True
    return False


def _from_security_rpm(pkg: str) -> bool:
    ok, out = _run(["dnf", "-q", "updateinfo", "list", "--installed", "--security"], timeout=60)
    return ok and any(ln.split()[-1].startswith(pkg + "-") for ln in out.split("\n") if ln.split())


def _dnf_protected() -> set:
    import glob
    out = set()
    for p in glob.glob("/etc/dnf/protected.d/*.conf"):
        try:
            with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                out |= {ln.strip() for ln in f.read(65536).split("\n") if ln.strip() and not ln.startswith("#")}
        except OSError:
            continue
    try:   # and protected_packages in [main] of dnf.conf
        with open("/etc/dnf/dnf.conf", encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(65536)
    except OSError:
        text = ""
    section = None
    for ln in text.split("\n"):
        t = ln.strip()
        if t.startswith("[") and t.endswith("]"):
            section = t[1:-1].strip()
        elif section == "main" and t.split("=", 1)[0].strip() == "protected_packages" and "=" in t:
            out |= {x for x in re.split(r"[\s,]+", t.split("=", 1)[1]) if x}
    return out | {"dnf", "rpm", "systemd", "sudo", "openssh-server", "kernel-core"}


def _pkg_kind() -> str | None:
    if runcmd.tool("apt-get") and runcmd.tool("dpkg"):
        return "deb"
    if runcmd.tool("dnf"):
        return "rpm"
    return None


def _pkg_argv(u: dict, simulate: bool) -> list[str] | None:
    op, pkg, ver = u.get("op"), str(u.get("package") or ""), str(u.get("version") or "")
    if not PKG_RE.fullmatch(pkg) or (op != "remove" and not VER_RE.fullmatch(ver)):
        return None
    kind = _pkg_kind()
    if kind == "deb":
        base = ["apt-get", "-q", "-y", "-o", "Dpkg::Options::=--force-confold"] + (["-s"] if simulate else [])
        if op == "remove":
            return base + ["remove", pkg]
        return base + ["--allow-downgrades", "install", f"{pkg}={ver}"]
    if kind == "rpm":
        base = ["dnf", "-q", "-y"] + (["--assumeno"] if simulate else [])
        if op == "remove":
            return base + ["remove", pkg]
        return base + (["downgrade"] if op == "install_version" else ["install"]) + [f"{pkg}-{ver}"]
    return None


_SIM_LINE = re.compile(r"^(Remv|Inst|Purg)\s+(\S+)(?:\s+\[([^\]]+)\])?(?:\s+\(([^\s)]+))?")
_SIM_DISK = re.compile(r"After this operation, ([\d.,]+) ([kMG]B) of additional disk space")


def _simulate(u: dict) -> dict | None:
    """What the change would really do, as the package manager says: {drags: other packages it changes, needed:
    installed packages that need it, set: {package: version before (None if not installed)}, disk: bytes it needs}.
    None if it cannot be done (the version is gone)."""
    argv = _pkg_argv(u, simulate=True)
    if argv is None:
        return None
    pkg = str(u.get("package"))
    kind = _pkg_kind()
    ok, out = _run(argv, timeout=120)
    needed: list[str] = []
    if kind == "deb":
        if not ok:
            return None
        touched = [(m.group(2).split(":", 1)[0], m.group(3)) for m in (_SIM_LINE.match(ln) for ln in out.split("\n"))
                   if m]
        ok2, rd = _run(["apt-cache", "rdepends", "--installed", "--no-suggests", "--no-recommends", pkg], timeout=30)
        if ok2:
            needed = sorted({ln.strip().lstrip("|").strip() for ln in rd.split("\n")[2:] if ln.strip()} - {pkg})
        disk = 0
        m = _SIM_DISK.search(out)
        if m:
            n = float(m.group(1).replace(",", ""))
            disk = int(n * {"kB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30}[m.group(2)])
    else:
        touched = [(w, None) for w in sorted({w for w in re.findall(r"^\s+(\S+)\s+\S+\s+\S+\s+\S+", out, re.M)})]
        ok2, rd = _run(["dnf", "-q", "repoquery", "--installed", "--whatrequires", pkg, "--qf", "%{name}"], timeout=60)
        if ok2:
            needed = sorted({ln.strip() for ln in rd.split("\n") if ln.strip()} - {pkg})
        disk = 0
    installed = {}
    try:
        from arx.modules import pkgdb
        installed = dict(pkgdb.installed_versions())
    except Exception:  # noqa: BLE001
        pass
    names = {n for n, _v in touched} | {pkg}
    return {"drags": sorted(n for n in names if n != pkg), "needed": needed,
            "set": {n: installed.get(n) for n in sorted(names)}, "disk": disk}


# ── doing it ─────────────────────────────────────────────────────────────────
def chosen(pl: dict, wanted: list[str] | None, accept_others: bool = False, accept_system: bool = False,
           accept_lockout: bool = False) -> tuple[list[dict], list[str]]:
    """The items to apply: the marked ones, or those named by their id. Someone else's needs --accept-others, the
    system's --accept-system, and what could close the last way in that administers --accept-lockout (as contain)."""
    problems = []
    avail = [i for i in pl["items"] if i["available"]]
    if not wanted:
        return [i for i in avail if i["default"]], problems
    out = []
    for w in wanted:
        hits = [i for i in avail if i["id"] == w]
        if not hits:
            problems.append(tr("{w} is not in the plan (see it with  arx users revert {name})", w=printable(w),
                               name=printable(pl["user"])))
        for h in hits:
            if h.get("needs") == "others" and not accept_others:
                problems.append(tr("{id} affects another account: to do it, add  --accept-others", id=h["id"]))
            elif h.get("needs") == "system" and not accept_system:
                problems.append(tr("{id} changes the system: to do it, add  --accept-system", id=h["id"]))
            elif h.get("danger") == "last_admin" and not accept_lockout:
                problems.append(tr("{id} could leave nobody who administers and can get in: to do it, add  "
                                   "--accept-lockout", id=h["id"]))
            elif h not in out:
                out.append({**h, "accepted": True} if h.get("danger") else h)
    # K2: what the chosen items would leave together
    together = [i for i in out if isinstance(i.get("_eff"), dict) and not i.get("accepted")]
    if together and not accept_lockout and _leaves_nobody(pl["user"], _merge_after(i["_eff"] for i in together)):
        problems.append(tr("together, {ids} could leave nobody who administers and can get in: to do it, add  "
                           "--accept-lockout", ids=", ".join(i["id"] for i in together)))
    return out, problems


FREE_MIN = 32 << 20          # bytes free in the state folder before any step (the record, the copies)
PKG_MARGIN = 200 << 20       # and on / for a package step, past what the package manager says it needs


def _free(path: str) -> int:
    try:
        st = os.statvfs(path)
        return st.f_bavail * st.f_frsize
    except OSError:
        return 0


def _snapshot(path: str) -> tuple[bool, str | None]:
    """A forensic copy of what is there now, kept in the vault whatever comes next: (it could be kept, its id).
    Nothing there: (True, None)."""
    from arx.modules.response import quarantine
    if not path or not os.path.lexists(path):
        return True, None
    try:
        kept = quarantine.quarantine_file(path, restorable=True, remove=False)
    except Exception:  # noqa: BLE001
        return False, None
    return (True, os.path.basename(str(kept))) if kept else (False, None)


def _finding(name: str, item: dict, stamp: str, by: str) -> dict:
    return {"kind": "account_reverted", "sev": "high", "fp_key": f"revert|{name}|{stamp}|{item['id']}",
            "detail": tr("revert of {name} ({by}): {what}", name=name, by=by, what=item["text"]),
            "target": {"user": name}}


def _register(name: str, item: dict, stamp: str, by: str, revert: dict, intent: str | None = None) -> str:
    from arx.modules.response import blocking, policy
    f = _finding(name, item, stamp, by)
    blocking.register_block(f, revert, ttl_min=None, **({"replaces": intent} if intent else {}))
    return policy.fingerprint(f)


def _ahead(name: str, item: dict, stamp: str, by: str, revert: dict, do) -> tuple[bool, list[str]]:
    """Writing ahead: the intention with what undoes it on the disk (fsync) BEFORE the step; if that cannot be
    written, the step is not done. Then the step, then its block in the registry in place of the intention."""
    from arx.modules.response import actuators, intents, policy
    act = actuators.REGISTRY.get(str(revert.get("tool") or ""))
    if act is not None and not act.prepare(revert):   # K1: what undoes it is known before the intention is written
        return False, []
    intent = policy._intend_block(_finding(name, item, stamp, by), revert)
    if intent is None:
        return False, []
    try:
        ok = bool(do())
    except Exception:
        intents._drop_intent(intent)
        raise
    if not ok:
        intents._drop_intent(intent)
        return False, []
    return True, [_register(name, item, stamp, by, revert, intent)]


def _apply_one(name: str, item: dict, stamp: str, by: str) -> dict:
    from arx.modules import actionlog, contain
    from arx.modules.response import accounts_lock, actuators, quarantine
    u, o = item["undo"], item["object"]
    op = u.get("op")
    res = {"id": item["id"], "text": item["text"], "ok": False, "undo": [], "done": ""}
    # R5: checked again right before, whether it was marked or chosen by hand: if it changed since the plan, not done
    if _state_token(item) != item.get("seen"):
        res["done"] = tr("it changed since the plan: not done (look at it again with  arx users revert {name})",
                         name=name)
        return res
    if _free(str(config.state_dir())) < FREE_MIN:
        res["done"] = tr("not enough room on the disk for the record of this step: not done")
        return res
    path = str(o.get("path") or u.get("path") or "")
    if op in ("quarantine", "restore", "disable_quarantine", "remove_key", "add_key"):
        ok_copy, snap = _snapshot(path)
        if not ok_copy:   # R3: without its forensic copy, the step is not done
            res["done"] = tr("the copy of how it is now could not be kept: not done")
            return res
        if snap:
            res["snapshot"] = snap
    risky = op in ADMIN_OPS and _would_leave_no_admin(u, name, path)
    if risky and not item.get("accepted"):
        res["done"] = tr("it could leave nobody who administers and can get in: not done (name it with "
                         "--accept-lockout)")
        return res
    doors = contain.admin_doors() if risky else None
    if op == "quarantine":
        kept = quarantine.quarantine_file(path, restorable=True, persistence=True)
        ok = bool(kept)
        res.update(ok=ok, undo=[f"quarantine:{os.path.basename(str(kept))}"] if ok else [],
                   done=tr("{path} is in the vault", path=path) if ok else tr("could not move {path}", path=path))
    elif op == "restore":
        expect = item.get("seen", "")[4:] if str(item.get("seen") or "").startswith("sha:") else None
        rv = {"tool": "file_restore", "path": path, "blob": u.get("blob"), "sha256": u.get("sha256"),
              "expect_now": expect, "mode": u.get("mode"), "uid": u.get("uid"), "gid": u.get("gid")}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["file_restore"].apply(rv))
        res.update(ok=ok, undo=undo, done=tr("{path} is as it was before", path=path) if ok else
                   tr("could not put {path} back", path=path))
        if ok and rv.get("stripped"):   # K4: never left set-uid, set-gid or writable by others, and it is said
            res["done"] += " · " + tr("its set-uid, set-gid or write for group and others were taken away")
        if ok and path.startswith(("/etc/sudoers", "/usr/local/etc/sudoers")) and runcmd.tool("visudo") \
                and not _run(["visudo", "-c"])[0]:
            actuators.REGISTRY["file_restore"].revert(rv)
            res.update(ok=False, undo=[], done=tr("sudo would not work with it: left as it was"))
    elif op in ("remove_key", "add_key"):
        rv = {"tool": "key_line", "path": path, "fingerprint": u.get("fingerprint"),
              "line": _key_line(u) if op == "add_key" else None, "add": op == "add_key"}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["key_line"].apply(rv))
        res.update(ok=ok, undo=undo, done=tr("done") if ok else tr("not done"))
    elif op in ("disable", "enable", "unmask", "disable_quarantine"):
        unit = str(u.get("unit") or "")
        verb = {"disable": "disable", "enable": "enable", "unmask": "unmask", "disable_quarantine": "disable"}[op]
        rv = {"tool": "unit_state", "unit": unit, "verb": verb, "now": op == "disable_quarantine"}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["unit_state"].apply(rv))
        if ok and op == "disable_quarantine" and path:
            kept = quarantine.quarantine_file(path, restorable=True, persistence=True)
            if kept:
                undo.append(f"quarantine:{os.path.basename(str(kept))}")
            _run(["systemctl", "daemon-reload"], timeout=30)
        res.update(ok=ok, undo=undo, done=tr("done") if ok else tr("not done"))
    elif op in ("remove", "reinstall", "install_version"):
        need = int(item.get("disk") or 0) + PKG_MARGIN
        if _free("/") < need or _free("/var") < need:
            res["done"] = tr("not enough room on the disk for the package manager: not done")
            return res
        # R4: the whole transaction, with its versions, so undo puts every package back as it was
        rv = {"tool": "pkg_revert", "op": op, "package": u.get("package"), "version": u.get("version"),
              "before": _pkg_version(str(u.get("package"))), "set": item.get("transaction") or {}}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["pkg_revert"].apply(rv))
        res.update(ok=ok, undo=undo, done=tr("done with the package manager") if ok else
                   tr("the package manager did not do it"))
    elif op == "lock_account":
        acct = str(u.get("account") or "")
        locked, msg = accounts_lock._lock_account(acct, _finding(name, item, stamp, by), allow_last_admin=True)
        res.update(ok=locked, done=msg, undo=[f"user:{acct}"] if locked else [])
    elif op in ("group_add", "group_remove"):
        acct = str(u.get("account") or "")
        try:
            uid = pwd.getpwnam(acct).pw_uid
        except KeyError:
            res["done"] = tr("account '{user}' no longer exists", user=acct)
            return res
        rv = {"tool": "gpasswd_back", "user": acct, "uid": uid, "group": u.get("group"), "add": op == "group_add"}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["gpasswd_back"].apply(rv))
        res.update(ok=ok, undo=undo, done=tr("done") if ok else tr("not done"))
    elif op in ("set_account", "restore_account"):
        rv = {"tool": "account_entry", "account": u.get("account"), "entry": u.get("entry"),
              "create": op == "restore_account", "now": _entry_now(str(u.get("account")))}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["account_entry"].apply(rv))
        res.update(ok=ok, undo=undo, done=tr("done") if ok else tr("not done"))
    elif op == "stop_and_block":
        rv = {"tool": "port_stop", "port": u.get("port"), "proto": u.get("proto"), "pid": u.get("pid"),
              "start": u.get("start")}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["port_stop"].apply(rv))
        blocked = _block_port(name, item, stamp, u)
        if blocked:
            undo.append(blocked)
        res.update(ok=ok or bool(blocked), undo=undo,
                   done=(tr("what listened is stopped, its program in the vault") if ok else tr("nothing listened")) +
                   ("; " + tr("the port is blocked in the kernel (with expiry)") if blocked else ""))
    elif op == "stop_container":
        rv = {"tool": "ctr_state", "id": u.get("id")}
        ok, undo = _ahead(name, item, stamp, by, rv, lambda: actuators.REGISTRY["ctr_state"].apply(rv))
        res.update(ok=ok, undo=undo, done=tr("stopped, its image kept") if ok else tr("not done"))
    if res["ok"] and doors is not None and not contain.admin_doors():
        # who administers afterwards: nobody with a way in (and accepted only by name): said loudly
        res["done"] += " · ⚠ " + tr("nobody who administers can get in now (accepted with --accept-lockout)")
    if res["ok"] and path:
        actionlog.note_arx(path, sha=_sha_now(path) if _exists(path) else None)
    return res


def _block_port(name: str, item: dict, stamp: str, u: dict) -> str | None:
    """The port it opened, blocked in the kernel like any other (nftables or ufw, with expiry); in arx undo."""
    from arx.modules.response import _base, blocking, policy, tier1
    port, proto = u.get("port"), u.get("proto") or "tcp"
    if type(port) is not int or proto not in ("tcp", "udp"):
        return None
    f = {"kind": "account_reverted", "sev": "high", "target": {"port": port, "proto": proto},
         "fp_key": f"revert|{name}|{stamp}|{item['id']}|port",
         "detail": tr("port {port}/{proto} opened by {name}, blocked when reverting", port=port, proto=proto,
                      name=name)}
    try:
        _status, rv = tier1._respond_port(f, f["target"], None, _base.DEFAULT_TTL_MIN)
    except Exception:  # noqa: BLE001
        return None
    if not rv:
        return None
    blocking.register_block(f, rv, ttl_min=_base.DEFAULT_TTL_MIN)
    return policy.fingerprint(f)


def _key_line(u: dict) -> str | None:
    """The line of that key, from the copy F2 kept of the file before."""
    from arx.modules import actionlog, cfgsem
    data = actionlog.blob(u.get("blob"))
    if not data:
        return None
    fp = u.get("fingerprint")
    for line in data.decode("utf-8", "replace").split("\n"):
        canon = cfgsem.authorized_keys(line).canon or ()
        if any(len(e) >= 4 and e[0] == "key" and e[2] == fp for e in canon):
            return line
    return None


def _entry_now(acct: str) -> list | None:
    try:
        p = pwd.getpwnam(acct)
    except KeyError:
        return None
    return [p.pw_uid, p.pw_gid, p.pw_dir, p.pw_shell]


def apply(pl: dict, items: list[dict], by: str, now: float | None = None) -> dict:
    """Do the chosen items, in order: the intention written before each step and its result after (`--undo` knows
    what was done even if the order dies half way); reverting again adds to what was reverted."""
    now = _now() if now is None else now
    name = pl["user"]
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))
    d = load()
    rec = d.get(name) if isinstance(d.get(name), dict) else None
    rec = rec or {"at": now, "by": by, "items": []}
    rec.update(last=now, last_by=by)
    d[name] = rec
    done = []
    # K2: once more just before, and without the cache: what the chosen items leave together
    together = [i for i in items if isinstance(i.get("_eff"), dict) and not i.get("accepted")]
    if together and _leaves_nobody(name, _merge_after(i["_eff"] for i in together)):
        stop = {i["id"] for i in together}
        items = [i for i in items if i["id"] not in stop]
        done += [{"id": i["id"], "text": i["text"], "ok": False, "undo": [],
                  "done": tr("together with the rest it could leave nobody who administers and can get in: not done "
                             "(name it with --accept-lockout)")} for i in together]
    for item in items:
        entry = {"id": item["id"], "text": item["text"], "ok": None, "undo": [], "done": "…", "stamp": stamp,
                 "op": (item.get("undo") or {}).get("op"),
                 "path": str((item.get("object") or {}).get("path") or (item.get("undo") or {}).get("path") or "")}
        rec["items"].append(entry)
        _save(d)
        try:
            got = _apply_one(name, item, stamp, by)
        except Exception as e:  # noqa: BLE001 - one item failing never stops the others
            got = {"id": item["id"], "text": item["text"], "ok": False, "done": type(e).__name__, "undo": []}
        entry.update({k: got.get(k) for k in ("ok", "undo", "done", "snapshot")})
        done.append(got)
        _save(d)
    from arx.modules.response import _base
    _base.record({"kind": "account_reverted", "sev": "high", "detail": tr("what {name} did, reverted by {by}: {n} of "
                                                                         "{m} item(s) done", name=name, by=by,
                                                                         n=sum(1 for x in done if x["ok"]),
                                                                         m=len(done)),
                  "target": {"user": name}, "by": by, "items": [{"id": x["id"], "ok": x["ok"]} for x in done],
                  "fp_key": f"account_reverted|{name}|{stamp}"})
    return {"user": name, "done": done, "stamp": stamp}


def _vaulted_since(path: str, stamp: str) -> str | None:
    """The vault entry of `path` moved there since `stamp` (YYYYmmddTHHMMSSZ), or None."""
    from arx.modules.response import quarantine
    try:
        t0 = calendar.timegm(time.strptime(stamp, "%Y%m%dT%H%M%SZ"))
    except ValueError:
        return None
    for q in quarantine.list_quarantine():
        if q.get("origin") != path:
            continue
        try:
            at = datetime.fromisoformat(str(q.get("at") or "").replace("Z", "+00:00")).timestamp()
        except ValueError:
            continue
        if at >= t0 - 1:
            return str(q.get("id"))
    return None


def _settle_cut(name: str, it: dict, by: str) -> tuple[bool | None, str]:
    """A step whose result was never written: its intention became its block (reconcile_intents, which looks at the
    real state) or went; if a block is there, it is undone; if not, it had not been done. What cannot be told stays."""
    from arx.modules.response import blocking, intents, policy
    try:
        intents.reconcile_intents()
    except Exception as _err:  # noqa: BLE001
        from arx.modules import vitals
        vitals.swallowed("revert._settle_cut", _err)
    fp = policy.fingerprint({"fp_key": f"revert|{name}|{it.get('stamp')}|{it['id']}"})
    if any(b.get("fp") == fp for b in blocking._load_blocks()):
        return blocking.unblock(fp, by=by, exact=True)
    if it.get("op") in ("quarantine", "disable_quarantine") and it.get("path"):
        # K1: a move to the vault has no intention of its own: the vault says whether it was done
        kept = _vaulted_since(str(it["path"]), str(it.get("stamp") or ""))
        if kept:
            from arx.modules.response import quarantine
            msg = quarantine.restore_quarantined(kept) or ""
            return not blocking.revert_failed(msg), msg or tr("it had been moved to the vault: it is back")
    if any((x.get("finding") or {}).get("fp_key") == f"revert|{name}|{it.get('stamp')}|{it['id']}"
           for x in intents._load_intents()):
        return None, tr("its intention is still pending: look at arx undo")
    return True, tr("it had not been done")


def undo_all(name: str, by: str) -> list[tuple[str, bool, str]]:
    """Put back what was reverted and is still in force; what could not be put back stays for another --undo."""
    from arx.modules.response import accounts_lock, blocking, quarantine
    d = load()
    rec = d.get(name)
    out = []
    if not rec:
        return out
    left = []
    for it in reversed(rec.get("items") or []):
        if it.get("ok") is None:        # R4: a step started and never closed: the real state decides
            ok, msg = _settle_cut(name, it, by)
            out.append((it["id"], bool(ok), msg))
            if not ok:
                left.append(it)
            continue
        failed = []
        for u in it.get("undo") or []:
            if u.startswith("user:"):
                msg = accounts_lock.unlock_account(u.split(":", 1)[1]) or ""
                ok = not blocking.revert_failed(msg)
            elif u.startswith("quarantine:"):
                msg = quarantine.restore_quarantined(u.split(":", 1)[1]) or ""
                ok = i18n.starts(msg, "restored")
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
    _base.record({"kind": "account_revert_undone", "sev": "med", "detail": tr("revert of {name} undone by {by}",
                                                                             name=name, by=by),
                  "target": {"user": name}, "by": by, "fp_key": f"account_revert_undone|{name}|{int(_now())}"})
    return out


# ── how it reads, and the command ────────────────────────────────────────────
def preview_text(pl: dict) -> str:
    if pl.get("refusal"):
        return tr("▸ Arx: nothing of {name} is reverted: {why}", name=printable(pl["user"]), why=pl["refusal"])
    lines = [tr("▸ Arx: reverting what {name} did would do this (nothing has been changed):", name=printable(pl["user"]))]
    if not pl["items"]:
        lines.append("  " + tr("The action log has nothing of {name} to revert.", name=printable(pl["user"])))
    for i in pl["items"]:
        mark = "[x]" if i["available"] and i["default"] else "[ ]"
        lines.append(f"  {mark} {i['id']}: {printable(i['action'])}")
        lines.append(f"        → {printable(i['text'])} · {i['certainty']}")
        for w in i["warnings"]:
            lines.append("        ⚠ " + printable(w))
        if not i["available"]:
            lines.append("        " + tr("not available: {why}", why=printable(i["why_not"])))
        elif not i["default"]:
            lines.append("        " + tr(NEVER_DEFAULT))
    for n in pl.get("notes") or []:
        lines.append("  · " + printable(n))
    lines.append(tr("\n  [x] is done with  arx users revert {name} --apply  (or choose:  --items id,id). Each step goes "
                    "to  arx undo.", name=printable(pl["user"])))
    return "\n".join(lines)


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def cli(name: str, do_apply: bool = False, items: str | None = None, yes: bool = False, undo: bool = False,
        since: str | None = None, as_json: bool = False, authorize=None, ask=None, cfg: dict | None = None,
        accept_others: bool = False, accept_system: bool = False, accept_lockout: bool = False) -> int:
    if not _is_root():
        print(tr("arx users revert needs root (it moves, restores and changes what the account left)"))
        return 2
    cfg = config.load_config() if cfg is None else cfg
    ask = input if ask is None else ask
    if undo:
        if not load().get(name):
            print(tr("Arx has nothing reverted of {name} in force.", name=printable(name)))
            return 1
        who = authorize("decide", f"users revert {name} --undo") if authorize else "root"
        if not who:
            return 1
        for ident, ok, msg in undo_all(name, who if isinstance(who, str) else "root"):
            print(("  ✓ " if ok else "  ⚠ ") + f"{ident}: {printable(msg)}")
        return 0
    t0 = None
    if since:
        try:
            t0 = time.mktime(time.strptime(since, "%Y-%m-%d"))
        except ValueError:
            print(tr("--since takes a date: YYYY-MM-DD"))
            return 2
    pl = plan(name, t0, cfg)
    if as_json and not do_apply:
        import sys
        sys.stdout.write(json.dumps(pl, ensure_ascii=False, indent=1, default=str) + "\n")
        return 0 if not pl.get("refusal") else 1
    print(preview_text(pl))
    if pl.get("refusal") or not do_apply:
        return 0 if not pl.get("refusal") else 1
    if cfg.get("observe_only"):
        print(tr("⚠ Arx is in its test mode (observe_only): it applies nothing. Turn it off with  arx config set "
                 "observe_only false"))
        return 1
    todo, problems = chosen(pl, [x.strip() for x in (items or "").split(",") if x.strip()] or None,
                            accept_others, accept_system, accept_lockout)
    for p in problems:
        print("  ⚠ " + p)
    if problems or not todo:
        if not todo and not problems:
            print(tr("Nothing to apply."))
        return 1
    print(tr("\n  It will apply: {ids}", ids=", ".join(i["id"] for i in todo)))
    if not yes:
        try:
            if ask(tr("  Revert it now? [y/N] ")).strip().lower() not in ("y", "s", "yes", "si", "sí"):
                print(tr("Nothing was changed."))
                return 1
        except EOFError:
            return 1
    who = authorize("decide", f"users revert {name} {','.join(i['id'] for i in todo)}") if authorize else "root"
    if not who:
        return 1
    if (cfg.get("revert") or {}).get("double_approval") and any(
            i["undo"].get("op") in ("remove", "restore_account") for i in todo):
        second = authorize("decide", f"users revert {name} (second approval)") if authorize else None
        if not second or second == who:
            print(tr("⚠ This needs a second Arx account to approve it (revert.double_approval): nothing was changed."))
            return 1
        if not _still_decides(str(who)):
            print("⚠ " + tr("Whoever asked for it first may no longer decide: nothing was reverted. Ask for it again."))
            return 1
    rep = apply(pl, todo, who if isinstance(who, str) else "root")
    for d in rep["done"]:
        print(("  ✓ " if d["ok"] else "  ⚠ ") + f"{d['id']}: {printable(str(d.get('done') or ''))}")
    print(tr("\n  Undo a step:  arx undo  ·  undo all of it:  arx users revert {name} --undo", name=printable(name)))
    return 0 if all(d["ok"] for d in rep["done"]) else 1


# ── 0.1.3 (F5): from the chat ────────────────────────────────────────────────
# what is marked by default is what the chat may revert; choosing items, what affects other accounts or the system and
# what could lock you out stay on the server. The plan shown has a fingerprint: when it is confirmed, the plan is
# worked out again and it is done only if it is the same one; if not, the new one is shown.
CHAT_PAGE = 12
APPROVAL_TTL_S = 30 * 60


def fingerprint(pl: dict, todo: list[dict]) -> str:
    body = json.dumps([[i["id"], i.get("seen"), (i.get("undo") or {}).get("op")] for i in todo] + [pl.get("user")],
                      sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()[:10]


def _chat_todo(pl: dict) -> list[dict]:
    todo, problems = chosen(pl, None)
    return [] if problems else todo


def chat_plan(name: str, page: int = 1, cfg: dict | None = None, pl: dict | None = None) -> str:
    """`/revert <account> [page]`: the marked, by page, with the fingerprint to confirm it (never paths or addresses)."""
    from arx.redact import for_chat
    pl = pl if pl is not None else plan(name, None, cfg)
    if pl.get("refusal"):
        return for_chat(tr("▸ Arx: nothing of {name} is reverted: {why}", name=name, why=pl["refusal"]))
    todo = _chat_todo(pl)
    lines = [for_chat(tr("▸ Arx: reverting what {name} did ({n} step(s); nothing has been changed):", name=name,
                         n=len(pl["items"])))]
    pages = max(1, -(-len(pl["items"]) // CHAT_PAGE))
    page = min(max(1, page), pages)
    for i in pl["items"][(page - 1) * CHAT_PAGE:page * CHAT_PAGE]:
        mark = "[x]" if i in todo else "[ ]"
        lines.append(f"{mark} {i['id']} · " + for_chat(i["action"]) + f" ({i['certainty']})")
    if pages > 1:
        lines.append(tr("Page {p} of {n}:  /revert {name} {next}", p=page, n=pages, name=for_chat(name),
                        next=page % pages + 1))
    if not todo:
        lines.append(tr("Nothing marked to revert from the chat. Choosing, on the server:  arx users revert {name}",
                        name=for_chat(name)))
        return "\n".join(lines)
    lines.append(tr("[x] is reverted with  /revert {name} {fp} <code>  (the plan is worked out again then: if it "
                    "changed, it is shown again). Choosing and the rest, on the server:  arx users revert {name}",
                    name=for_chat(name), fp=fingerprint(pl, todo)))
    return "\n".join(lines)


def _approvals_path():
    return config.state_dir() / "revert-approvals.json"


def _waits(e) -> bool:
    """Is that first approval still waiting? By the clocks that a change of the wall clock does not move."""
    return obstime.alive_marked(e, ttl_max=APPROVAL_TTL_S)


def _needs_second(todo: list[dict], cfg: dict) -> bool:
    return bool((cfg.get("revert") or {}).get("double_approval")) and any(
        (i.get("undo") or {}).get("op") in ("remove", "restore_account") for i in todo)


def _chat_done(rep: dict) -> list[str]:
    """One line per step: what it was and, if it was not done, why (never paths or addresses)."""
    from arx.redact import for_chat
    return [("✓ " if d["ok"] else "⚠ ") + f"{d['id']} · " + for_chat(str(d.get("text") or "")) +
            ("" if d["ok"] or not d.get("done") else ": " + for_chat(str(d["done"]))) for d in rep["done"]]


def chat_apply(name: str, fp: str, by: str, cfg: dict | None = None, now: float | None = None) -> tuple[bool, str]:
    """Revert the marked of `name` if the plan worked out now has the fingerprint `fp` (the one that was shown). With
    revert.double_approval and a step that removes or restores an account, the first one is noted and another person
    with decide approves it with  /revert approve <id> <code>."""
    from arx.redact import for_chat
    cfg = config.load_config() if cfg is None else cfg
    now = _now() if now is None else now
    if cfg.get("observe_only"):
        return False, tr("Arx is in its test mode (observe_only): it applies nothing.")
    pl = plan(name, None, cfg)
    todo = _chat_todo(pl)
    if pl.get("refusal") or not todo or fingerprint(pl, todo) != fp:
        return False, tr("The plan changed since it was shown: nothing was reverted. This is it now:") + "\n" + \
            chat_plan(name, cfg=cfg, pl=pl)
    if _needs_second(todo, cfg):
        aid = hashlib.sha256(f"{name}|{fp}|{by}|{now}".encode()).hexdigest()[:6]
        with config.locked("revert-approvals"):
            d = config.read_json(_approvals_path(), {}) or {}
            d = {k: v for k, v in d.items() if _waits(v)}
            d[aid] = {"name": name, "fp": fp, "by": by, "plazo": obstime.stamp(APPROVAL_TTL_S)}
            config.write_json(_approvals_path(), d)
        return True, for_chat(tr("Noted: this needs a second person with decide (revert.double_approval). They "
                                 "approve it with  /revert approve {id} <code>  within 30 minutes.", id=aid))
    rep = apply(pl, todo, by)
    lines = [for_chat(tr("Reverted of {name}:", name=name))]
    lines += _chat_done(rep)
    lines.append(tr("The details and how to undo it, on the server:  arx users revert {name} --undo",
                    name=for_chat(name)))
    return all(d["ok"] for d in rep["done"]), "\n".join(lines)


def _still_decides(name: str) -> bool:
    """Does the account that gave the first approval still have «decide», now that it is going to be done?"""
    from arx import accounts
    if not accounts.exist():
        return True
    return "decide" in accounts.perms_of(accounts.load()["accounts"].get(name))


def chat_approve(aid: str, by: str, cfg: dict | None = None) -> tuple[bool, str]:
    """The second approval: another person (never the one who asked), and the plan still the one that was shown."""
    cfg = config.load_config() if cfg is None else cfg
    if cfg.get("observe_only"):
        return False, tr("Arx is in its test mode (observe_only): it applies nothing.")
    with config.locked("revert-approvals"):
        d = config.read_json(_approvals_path(), {}) or {}
        e = d.get(aid) if isinstance(d, dict) else None
        if not _waits(e):
            return False, tr("No revert waiting for approval with id {id}.", id=aid)
        if e.get("by") == by:
            return False, tr("The second approval is someone else's: the same person cannot give both.")
        d.pop(aid, None)
        config.write_json(_approvals_path(), d)
    pl = plan(e["name"], None, cfg)
    todo = _chat_todo(pl)
    if not todo or fingerprint(pl, todo) != e["fp"]:
        return False, tr("The plan changed since it was shown: nothing was reverted. This is it now:") + "\n" + \
            chat_plan(e["name"], cfg=cfg, pl=pl)
    if not _still_decides(str(e.get("by") or "").partition(":")[2]):
        return False, tr("Whoever asked for it first may no longer decide: nothing was reverted. Ask for it again.")
    from arx.redact import for_chat
    rep = apply(pl, todo, f"{e['by']}+{by}")
    lines = [for_chat(tr("Reverted of {name} (approved by two people):", name=e["name"]))]
    lines += _chat_done(rep)
    return all(x["ok"] for x in rep["done"]), "\n".join(lines)
