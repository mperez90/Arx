"""0.1.3 · B75: a service that suddenly asks about the machine it runs on.

Who gets in through a service (a web application, a database) starts by asking where they are: which account this is,
which system, who else is in, what listens, which programs run with someone else's permissions. Each of those questions is
ordinary; many different ones in a few minutes, from a service that never asked them before, are a step. Only a step: it
goes to the book of 90 days (riskbook) as `discovery`, which on its own never raises anything, and to the log, so that
whoever reads the story later can see what was asked.

What a service asks as part of its work is learnt by itself: a question it already asked on a previous day no longer
counts (the agent that measures the machine every minute, the nightly copy, the hourly automation). The maintenance of
packages and of the system itself is left out.
"""
from __future__ import annotations

import os
import re
import time

from arx.i18n import tr

WINDOW_S = 300          # the questions of one visit
NEED = 8                # different questions...
NEED_ABOUT = 4          # ...about different things (eight ways of listing disks are an inventory of disks)
HABIT_S = 20 * 3600     # asked before that: it is its habit
KEEP_S = 90 * 86400     # a habit that is not seen for this long is forgotten
SUBJECTS_MAX = 512      # services with habits
HABITS_MAX = 96         # habits of one service
RECENT_MAX = 256        # services with recent questions

# program → what it asks about. Those in _BY_ARGS only ask with certain arguments.
ASKS = {**dict.fromkeys(("id", "whoami", "groups", "logname"), "account"),
        **dict.fromkeys(("w", "who", "users", "last", "lastlog", "finger"), "people"),
        **dict.fromkeys(("uname", "hostname", "hostnamectl", "arch", "uptime", "lsb_release", "timedatectl"), "system"),
        **dict.fromkeys(("ss", "netstat", "ifconfig", "route", "arp", "nstat", "iptables", "ip6tables", "nft"), "network"),
        **dict.fromkeys(("ps", "pstree", "top", "pgrep", "lsof"), "processes"),
        **dict.fromkeys(("lsblk", "df", "findmnt", "blkid"), "disks"),
        **dict.fromkeys(("lscpu", "lspci", "lsmod", "nproc", "free", "dmidecode", "lshw", "systemd-detect-virt"),
                        "hardware"),
        **dict.fromkeys(("getcap", "getfacl"), "permissions"), "printenv": "account", "getent": "people"}
_WORDS = re.compile(r"^(?:list-[a-z-]{1,24}|status|show|cat)$")
_FILES = re.compile(r"^(?:/etc/(?:passwd|group|shadow|sudoers|crontab|hosts|fstab|resolv\.conf|os-release|issue|"
                    r"[a-z]{1,12}-release|ssh/sshd_config|cron\.[a-z]{1,8}|sudoers\.d)/?|/proc/(?:version|cpuinfo|mounts|"
                    r"net/[a-z0-9]{1,8})|/home/?|/root/?|/root/\.ssh/?)$")
_FIND = ("-perm", "-writable", "-uid", "-user", "-nouser", "-group")
_READERS = frozenset({"cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "awk", "gawk", "mawk", "cut", "ls",
                      "stat", "strings"})
_MULTI = frozenset({"busybox", "toybox", "coreutils", "xtables-nft-multi", "xtables-legacy-multi"})   # one file, many names

_recent: dict[str, dict[str, float]] = {}   # service → question → when (seconds since boot)


def reset() -> None:
    _recent.clear()


def question(exe: str, argv: list | None) -> tuple[str, str] | None:
    """(program, what it asks about), or None: that program with those arguments asks nothing."""
    args = [a for a in argv or [] if isinstance(a, str)]
    name = os.path.basename(exe or "")
    if name in _MULTI and args:
        name = os.path.basename(args[0])
        if name in _MULTI:
            args = args[1:]
            name = os.path.basename(args[0]) if args else ""
    name = name.removesuffix(".procps")
    about = ASKS.get(name)
    if about:
        return name, about
    rest = args[1:]
    if name == "find":
        return ("find", "permissions") if any(a in _FIND for a in rest) else None
    if name in _READERS:
        path = next((a for a in rest if _FILES.match(a)), None)
        return (path.rstrip("/"), "files") if path else None
    if name == "ip":
        return ("ip", "network") if not any(a in ("add", "del", "set", "replace", "link", "exec") for a in rest) and rest \
            else None
    if name == "env":
        return ("env", "account") if len(args) == 1 else None
    if name == "mount":
        return ("mount", "disks") if len(args) == 1 else None
    if name in ("systemctl", "loginctl"):
        return (name, "processes") if any(_WORDS.match(a) for a in rest) else None
    if name == "crontab":
        return ("crontab", "files") if "-l" in rest else None
    if name == "sudo":
        return ("sudo", "permissions") if "-l" in rest else None
    if name in ("dpkg", "rpm", "dpkg-query"):
        return (name, "system") if any(a in ("-l", "-qa", "--list") for a in rest) else None
    return None


def _who(ev: dict) -> tuple[str, str]:
    """(subject of the book, key of the habit). What a scheduled task of a person asks is that person's."""
    from arx.modules import intrusion
    unit = str(ev.get("unit") or "").rsplit("/", 1)[-1]
    user = str(ev.get("user") or "")
    if unit in ("cron.service", "crond.service", "anacron.service", "atd.service"):
        if user and user != "root" and intrusion.privilege(user) != "service":
            return f"user:{user}", f"{unit}|{user}"
        return f"unit:{unit}", f"{unit}|{user}"
    return f"unit:{unit}", unit


def take(events: list[dict], habits: dict, skip, now: float | None = None, learning=None) -> list[dict]:
    """The programs services started since the last sweep. `habits`: service → question → [first, last], kept with the
    profiles. `skip(unit)`: services that look after the system. `learning(path)`: Arx is still learning what that
    service does, so its first questions are habits and not a visit. Returns the visits: `{subject, unit, asked, at}`."""
    from arx.modules import born, execwatch
    now = time.time() if now is None else now
    out = []
    for ev in events:
        asked = question(ev.get("exe") or "", ev.get("argv"))
        if not asked:
            continue
        unit = str(ev.get("unit") or "").rsplit("/", 1)[-1]
        if not unit or skip(unit) or execwatch._parent_is_manager(ev):
            continue
        name = asked[0]
        subject, key = _who(ev)
        mine = habits.get(key)
        if not isinstance(mine, dict):
            mine = habits[key] = {}
        seen = mine.get(name)
        if not (isinstance(seen, list) and len(seen) == 2 and 0 <= now - seen[1] <= KEEP_S):
            mine.pop(name, None)
            if len(mine) >= HABITS_MAX:
                mine.pop(min(mine, key=lambda n: mine[n][1] if isinstance(mine[n], list) and len(mine[n]) == 2 else 0))
            seen = mine[name] = [int(now), int(now)]
        seen[1] = int(now)
        if now - seen[0] >= HABIT_S:
            continue
        start = ev.get("start")
        at = start / born.CLK_TCK if isinstance(start, int) and start > 0 else time.monotonic()
        recent = _recent.pop(key, {})
        recent[name] = max(at, recent.get(name, 0.0))
        recent = {n: t for n, t in recent.items() if abs(at - t) <= WINDOW_S}
        _recent[key] = recent   # the last one to ask, at the end
        while len(_recent) > RECENT_MAX:
            _recent.pop(next(iter(_recent)))
        if len(recent) >= NEED and len({_about(n) for n in recent}) >= NEED_ABOUT:
            if learning is None or not learning(str(ev.get("unit") or "")):
                out.append({"subject": subject, "unit": unit, "asked": sorted(recent), "at": now})
            _recent.pop(key, None)
    _prune(habits, now)
    return out


def _about(name: str) -> str:
    return ASKS.get(name) or {"find": "permissions", "sudo": "permissions", "ip": "network", "env": "account",
                              "mount": "disks", "systemctl": "processes", "loginctl": "processes", "dpkg": "system",
                              "dpkg-query": "system", "rpm": "system"}.get(name, "files")


def _prune(habits: dict, now: float) -> None:
    if len(habits) <= SUBJECTS_MAX:
        return
    last = {k: max((v[1] for v in q.values() if isinstance(v, list) and len(v) == 2), default=0) if isinstance(q, dict)
            else 0 for k, q in habits.items()}
    for k in sorted(last, key=last.get)[:len(habits) - SUBJECTS_MAX]:
        habits.pop(k, None)


def note(events: list[dict], st: dict, skip, now: float | None = None, learning=None) -> list[dict]:
    """From the sweep of the profiles: each visit, one step in the book and one line in the log. No finding."""
    from arx.modules import response, riskbook
    habits = st.get("asks")
    if not isinstance(habits, dict):
        habits = st["asks"] = {}
    visits = take(events, habits, skip, now, learning)
    if not visits:
        return []
    steps = []
    for v in visits:
        at = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(v["at"]))
        fp = riskbook.digest(f"service_recon|{v['subject']}|{int(v['at'] // 86400)}")
        steps.append({"subject": v["subject"], "at": at, "cls": "discovery", "kind": "service_recon", "sev": 1, "fp": fp})
        response.record({"kind": "service_recon", "sev": "info",
                         "detail": tr("{unit} asked {n} different things about this system within a few minutes, and it "
                                      "had not asked them before: {list}. Nothing to do on its own: it is kept with the "
                                      "history of that service", unit=v["unit"], n=len(v["asked"]),
                                      list=", ".join(v["asked"])[:300]),
                         "target": {"unit": v["unit"], "fp": fp}})
    riskbook.add(steps, now)
    return visits
