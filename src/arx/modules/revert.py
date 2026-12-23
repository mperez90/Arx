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

import hashlib
import json
import os
import pwd
import re
import time

from arx import config, runcmd
from arx.i18n import N_, tr
from arx.redact import printable

STATE = "reverted.json"
NAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$")
PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,127}$")
VER_RE = re.compile(r"^[A-Za-z0-9.+~:_-]{1,64}$")
UNIT_RE = re.compile(r"^[A-Za-z0-9@_.:\\-]{1,200}\.(?:service|socket|timer|path|mount|target)$")
CONTEXT_ONLY = frozenset({"container_cmd", "service_cmd", "service_run", "sudo", "su", "loginuid_change", "many",
                          "account_lock", "account_unlock"})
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


def plan(name: str, since: float | None = None, cfg: dict | None = None, now: float | None = None) -> dict:
    """What reverting what `name` did would do, item by item. Changes nothing."""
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
    # by object: the first action of the account on it decides how it is put back; the others are its history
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
        later = [b for b in every if float((b.get("when") or {}).get("t") or 0) > t_last and b is not last
                 and (b.get("who") or {}).get("user") != name]
        it = {"id": ident, "what": first.get("what"), "action": actionlog.describe(last), "undo": dict(first["undo"]),
              "object": dict(first.get("object") or {}), "certainty": last.get("certainty"),
              "why": list(last.get("why") or []), "text": text, "default": True, "available": True,
              "why_not": None, "warnings": [], "history": len(hist), "last": dict(last)}
        if last.get("certainty") != actionlog.STRONG:
            it["default"] = False
            it["warnings"].append(tr("weak: {why}", why=actionlog.reasons(last)))
        by = _changed_by(last, later)
        left = still_as_left(last)
        if by is not None or left is False:
            it["default"] = False
            it["warnings"].append(tr("changed since by {who}: reverting it would undo that too", who=printable(by or tr("someone without a record"))))
        _more_cares(it, name)
        out["items"].append(it)
    try:
        from arx.modules import contain
        if name not in contain.load():
            out["notes"].append(tr("the account is not contained: what is undone it can do again (arx users contain {name})", name=printable(name)))
    except Exception:  # noqa: BLE001
        pass
    return out


def _more_cares(it: dict, name: str) -> None:
    """What the person has to know before choosing it: a package's file, Arx's own, what a package change takes with
    it, a copy that is not there, the last administrator."""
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
        drags, needed = _simulate(u)
        if needed:
            it.update(available=False, why_not=tr("other packages need it: {pkgs}", pkgs=", ".join(needed[:8])), default=False)
        elif drags:
            it["default"] = False
            it["warnings"].append(tr("the package manager would also take: {pkgs}", pkgs=", ".join(drags[:8])))
        if drags is None:
            it.update(available=False, why_not=tr("the version {version} is no longer in the repositories", version=printable(str(u.get("version")))),
                      default=False)
    if op in ("group_remove", "lock_account") and _would_leave_no_admin(u, name):
        it["default"] = False
        it["warnings"].append(tr(WARN["last_admin"]))


def _would_leave_no_admin(u: dict, name: str) -> bool:
    try:
        from arx.modules import contain
        acct = str(u.get("account") or "")
        if u.get("op") == "group_remove" and str(u.get("group")) not in ("sudo", "wheel", "admin"):
            return False
        return contain._last_admin(acct)
    except Exception:  # noqa: BLE001
        return True


# ── packages: only with the manager, simulated first ─────────────────────────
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


_SIM_LINE = re.compile(r"^(Remv|Inst|Purg)\s+(\S+)")


def _simulate(u: dict) -> tuple[list[str] | None, list[str]]:
    """(other packages the change would take with it, or None if it cannot be done; packages that need it)."""
    argv = _pkg_argv(u, simulate=True)
    if argv is None:
        return None, []
    ok, out = _run(argv, timeout=120)
    pkg = str(u.get("package"))
    if _pkg_kind() == "deb":
        if not ok:
            return None, []
        touched = [m.group(2) for m in (_SIM_LINE.match(ln) for ln in out.split("\n")) if m]
        others = [p for p in touched if p.split(":", 1)[0] != pkg]
        if u.get("op") == "remove":
            return others, []
        return others, []
    # dnf --assumeno ends with an error by design: what it would do is in its listing
    others = sorted({w for w in re.findall(r"^\s+(\S+)\s+\S+\s+\S+\s+\S+", out, re.M) if w != pkg})
    return others, []


# ── doing it ─────────────────────────────────────────────────────────────────
def chosen(pl: dict, wanted: list[str] | None) -> tuple[list[dict], list[str]]:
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
        out += [h for h in hits if h not in out]
    return out, problems


def _snapshot(path: str) -> str | None:
    """A forensic copy of what is there now, kept in the vault whatever comes next."""
    from arx.modules.response import quarantine
    if not path or not os.path.lexists(path):
        return None
    try:
        kept = quarantine.quarantine_file(path, restorable=True, remove=False)
    except Exception:  # noqa: BLE001
        return None
    return os.path.basename(str(kept)) if kept else None


def _register(name: str, item: dict, stamp: str, by: str, revert: dict) -> str:
    from arx.modules.response import blocking, policy
    f = {"kind": "account_reverted", "sev": "high", "fp_key": f"revert|{name}|{stamp}|{item['id']}",
         "detail": tr("revert of {name} ({by}): {what}", name=name, by=by, what=item["text"]),
         "target": {"user": name}}
    blocking.register_block(f, revert, ttl_min=None)
    return policy.fingerprint(f)


def _apply_one(name: str, item: dict, stamp: str, by: str) -> dict:
    from arx.modules import actionlog
    from arx.modules.response import accounts_lock, actuators, quarantine
    u, o = item["undo"], item["object"]
    op = u.get("op")
    res = {"id": item["id"], "text": item["text"], "ok": False, "undo": [], "done": ""}
    # checked again right before: if it changed between the plan and now, it is not done
    left = still_as_left(item["last"])
    if left is False and item.get("default"):
        res["done"] = tr("it changed since the plan: not done")
        return res
    path = str(o.get("path") or u.get("path") or "")
    if op in ("quarantine", "restore", "disable_quarantine", "remove_key", "add_key"):
        snap = _snapshot(path)
        if snap:
            res["snapshot"] = snap
    if op == "quarantine":
        kept = quarantine.quarantine_file(path, restorable=True, persistence=True)
        ok = bool(kept)
        res.update(ok=ok, undo=[f"quarantine:{os.path.basename(str(kept))}"] if ok else [],
                   done=tr("{path} is in the vault", path=path) if ok else tr("could not move {path}", path=path))
    elif op == "restore":
        rv = {"tool": "file_restore", "path": path, "blob": u.get("blob"), "sha256": u.get("sha256")}
        ok = actuators.REGISTRY["file_restore"].apply(rv)
        res.update(ok=ok, undo=[_register(name, item, stamp, by, {**rv, "now": res.get("snapshot")})] if ok else [],
                   done=tr("{path} is as it was before", path=path) if ok else tr("could not put {path} back",
                                                                                     path=path))
        if ok and path.startswith(("/etc/sudoers", "/usr/local/etc/sudoers")) and runcmd.tool("visudo") \
                and not _run(["visudo", "-c"])[0]:
            actuators.REGISTRY["file_restore"].revert({**rv, "now": res.get("snapshot")})
            res.update(ok=False, undo=[], done=tr("sudo would not work with it: left as it was"))
    elif op in ("remove_key", "add_key"):
        rv = {"tool": "key_line", "path": path, "fingerprint": u.get("fingerprint"),
              "line": _key_line(u) if op == "add_key" else None, "add": op == "add_key"}
        ok = actuators.REGISTRY["key_line"].apply(rv)
        res.update(ok=ok, undo=[_register(name, item, stamp, by, rv)] if ok else [],
                   done=tr("done") if ok else tr("not done"))
    elif op in ("disable", "enable", "unmask", "disable_quarantine"):
        unit = str(u.get("unit") or "")
        verb = {"disable": "disable", "enable": "enable", "unmask": "unmask", "disable_quarantine": "disable"}[op]
        rv = {"tool": "unit_state", "unit": unit, "verb": verb, "now": op == "disable_quarantine"}
        ok = actuators.REGISTRY["unit_state"].apply(rv)
        undo = [_register(name, item, stamp, by, rv)] if ok else []
        if ok and op == "disable_quarantine" and path:
            kept = quarantine.quarantine_file(path, restorable=True, persistence=True)
            if kept:
                undo.append(f"quarantine:{os.path.basename(str(kept))}")
            _run(["systemctl", "daemon-reload"], timeout=30)
        res.update(ok=ok, undo=undo, done=tr("done") if ok else tr("not done"))
    elif op in ("remove", "reinstall", "install_version"):
        before = _pkg_version(str(u.get("package")))
        rv = {"tool": "pkg_revert", "op": op, "package": u.get("package"), "version": u.get("version"),
              "before": before}
        ok = actuators.REGISTRY["pkg_revert"].apply(rv)
        res.update(ok=ok, undo=[_register(name, item, stamp, by, rv)] if ok else [],
                   done=tr("done with the package manager") if ok else tr("the package manager did not do it"))
    elif op == "lock_account":
        acct = str(u.get("account") or "")
        if _would_leave_no_admin(u, name) and item.get("default") is not False and not item.get("accepted"):
            res["done"] = tr(WARN["last_admin"])
            return res
        locked, msg = accounts_lock._lock_account(acct, {"kind": "account_reverted", "sev": "high",
                                                         "target": {"user": acct},
                                                         "fp_key": f"revert|{name}|{stamp}|{item['id']}"},
                                                  allow_last_admin=True)
        res.update(ok=locked, done=msg, undo=[f"user:{acct}"] if locked else [])
    elif op in ("group_add", "group_remove"):
        acct = str(u.get("account") or "")
        try:
            uid = pwd.getpwnam(acct).pw_uid
        except KeyError:
            res["done"] = tr("account '{user}' no longer exists", user=acct)
            return res
        rv = {"tool": "gpasswd", "user": acct, "uid": uid, "group": u.get("group"), "add": op == "group_add"}
        tool = actuators.REGISTRY["gpasswd"]
        ok = tool.revert(rv) is not None if op == "group_add" else tool.apply(rv)
        res.update(ok=bool(ok), undo=[_register(name, item, stamp, by, {**rv, "tool": "gpasswd_back"})] if ok else [],
                   done=tr("done") if ok else tr("not done"))
    elif op in ("set_account", "restore_account"):
        rv = {"tool": "account_entry", "account": u.get("account"), "entry": u.get("entry"),
              "create": op == "restore_account", "now": _entry_now(str(u.get("account")))}
        ok = actuators.REGISTRY["account_entry"].apply(rv)
        res.update(ok=ok, undo=[_register(name, item, stamp, by, rv)] if ok else [],
                   done=tr("done") if ok else tr("not done"))
    elif op == "stop_and_block":
        rv = {"tool": "port_stop", "port": u.get("port"), "proto": u.get("proto"), "pid": u.get("pid"),
              "start": u.get("start")}
        ok = actuators.REGISTRY["port_stop"].apply(rv)
        undo = [_register(name, item, stamp, by, rv)] if ok else []
        blocked = _block_port(name, item, stamp, u)
        if blocked:
            undo.append(blocked)
        res.update(ok=ok or bool(blocked), undo=undo,
                   done=(tr("what listened is stopped, its program in the vault") if ok else tr("nothing listened")) +
                   ("; " + tr("the port is blocked in the kernel (with expiry)") if blocked else ""))
    elif op == "stop_container":
        rv = {"tool": "ctr_state", "id": u.get("id")}
        ok = actuators.REGISTRY["ctr_state"].apply(rv)
        res.update(ok=ok, undo=[_register(name, item, stamp, by, rv)] if ok else [],
                   done=tr("stopped, its image kept") if ok else tr("not done"))
    if res["ok"]:
        actionlog.note_arx(path) if path else None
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
    for item in items:
        entry = {"id": item["id"], "text": item["text"], "ok": None, "undo": [], "done": "…", "stamp": stamp}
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
        failed = []
        for u in it.get("undo") or []:
            if u.startswith("user:"):
                msg = accounts_lock.unlock_account(u.split(":", 1)[1]) or ""
                ok = not blocking.revert_failed(msg)
            elif u.startswith("quarantine:"):
                msg = quarantine.restore_quarantined(u.split(":", 1)[1]) or ""
                ok = msg.startswith(tr("restored"))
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
        since: str | None = None, as_json: bool = False, authorize=None, ask=None, cfg: dict | None = None) -> int:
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
    todo, problems = chosen(pl, [x.strip() for x in (items or "").split(",") if x.strip()] or None)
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
    who = authorize("decide", f"users revert {name} " + ",".join(i["id"] for i in todo)) if authorize else "root"
    if not who:
        return 1
    if (cfg.get("revert") or {}).get("double_approval") and any(
            i["undo"].get("op") in ("remove", "restore_account") for i in todo):
        second = authorize("decide", f"users revert {name} (second approval)") if authorize else None
        if not second or second == who:
            print(tr("⚠ This needs a second Arx account to approve it (revert.double_approval): nothing was changed."))
            return 1
    rep = apply(pl, todo, who if isinstance(who, str) else "root")
    for d in rep["done"]:
        print(("  ✓ " if d["ok"] else "  ⚠ ") + f"{d['id']}: {printable(str(d.get('done') or ''))}")
    print(tr("\n  Undo a step:  arx undo  ·  undo all of it:  arx users revert {name} --undo", name=printable(name)))
    return 0 if all(d["ok"] for d in rep["done"]) else 1
