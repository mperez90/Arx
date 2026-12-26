"""Arx · doors: who can still get in today and administer this server.

One implementation for every guard that must not lock the administrators out (an automatic account lock, `arx
authorize`, containing or reverting an account) and for closing the doors an intruder could use. It reads what sshd,
PAM, shadow and sudo really do for each account, as measured against a real sshd and sudo, and says for each way in
"yes", "no" or "unknown", with the reason.

  · Not locking people out: only "yes" counts. In doubt, it is not a door, and the reason says why.
  · Closing an intruder's doors: "yes" and "unknown" count.
  · A door the intruder opened is not a door: with `since` (the start of the incident), every piece of the way in (the
    account, its key, its group, its password, the sudo rule) must be in the accepted baseline from before that time and
    unchanged. What cannot be placed is "unknown".

Everything is read through an `Env` (a root directory and the commands it runs), so the tests run the real logic over
real configurations.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import fnmatch
import glob
import hashlib
import hmac
import ipaddress
import os
import re
import stat
import struct
import subprocess
import threading
import time

from arx.i18n import N_, tr
from arx.textio import textlines

YES, NO, UNKNOWN = "yes", "no", "unknown"
NO_ANSWER = object()   # a read of what the account controls that did not answer in time
TEST_ORIGIN = "192.0.2.1"   # an address from outside, when the account's own origin is not known
KEYS_MAX_BYTES = 16 << 20   # past this, the keys file is «unknown», never «no» (sshd reads it whole)
KEY_LINE_PARSE = 64 << 10   # of each line, what is read for its options and its key (a long comment stays out)
USER_IO_S = 5.0             # the deadline for what the account controls (its home, its keys)
CACHE_S = 60.0
UNKNOWN_S = 5.0            # with something that could not be checked: asked again soon
CONSOLE_DAYS = 90
ORIGINS_MAX = 4   # the accepted origins of an account that are tried (sshd's Match blocks, from=), most used first
FIRST_SEAL_DAYS = 7
NO_LOGIN_SHELLS = ("nologin", "false", "true", "sync", "shutdown", "halt")
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}\$?$")

# why each way in does not count (public text, in English; Spanish in locale_es)
WHY = {
    "no_account": N_("the account does not exist"),
    "shell": N_("its shell does not let it in ({shell})"),
    "account_expired": N_("the account has expired"),
    "password_inactive": N_("its password expired long ago and the account is inactive"),
    "password_change_no_password": N_("it must change its password and has none it can use"),
    "password_change_interactive": N_("it must change its password when it gets in, in a session with a terminal"),
    "nologin": N_("/etc/nologin lets only root in"),
    "no_shadow": N_("its entry in /etc/shadow could not be read"),
    "sshd_off": N_("sshd is neither running nor enabled"),
    "sshd_config_invalid": N_("sshd does not accept its own configuration: it would not start again"),
    "sshd_loopback": N_("sshd listens only on this machine"),
    "sshd_denyusers": N_("sshd refuses it (DenyUsers)"),
    "sshd_allowusers": N_("sshd does not let it in (AllowUsers)"),
    "sshd_denygroups": N_("sshd refuses its group (DenyGroups)"),
    "sshd_allowgroups": N_("sshd does not let its groups in (AllowGroups)"),
    "root_login": N_("sshd does not let root in that way (PermitRootLogin)"),
    "usepam_no_locked": N_("its password is locked and sshd runs without PAM: it refuses the account, keys too"),
    "pam_account": N_("PAM refuses the account"),
    "pam_session": N_("PAM refuses to open its session"),
    "pam_auth": N_("PAM refuses its password"),
    "pam_unknown": N_("what PAM decides for it cannot be known here"),
    "authmethods_unsatisfiable": N_("sshd asks for more than it has (AuthenticationMethods)"),
    "authmethods_unknown": N_("sshd asks for a method that cannot be checked here (AuthenticationMethods)"),
    "pubkey_off": N_("sshd does not take keys"),
    "no_keys": N_("it has no key that sshd would take"),
    "no_password": N_("it has no password it can use"),
    "password_off": N_("sshd does not take passwords"),
    "strictmodes": N_("sshd ignores its keys: someone else can write their file or a folder above it (StrictModes)"),
    "strictmodes_unmeasured": N_("its keys file can be written by its group, and this sshd has not been measured "
                                 "with that"),
    "keys_unknown": N_("its keys file could not be read in time, or it is too big to read whole"),
    "keys_from_elsewhere": N_("sshd also takes keys from a command or from a certificate authority"),
    "sshd_unknown": N_("what sshd applies to it could not be asked"),
    "depends_on_origin": N_("what sshd does with it depends on where it comes from, and that is not known"),
    "sshd_forcecommand": N_("sshd runs a fixed command for it (ForceCommand): it gets in, not to administer"),
    "sshd_chroot": N_("sshd shuts it in a folder (ChrootDirectory): it gets in, not to administer"),
    "key_forced_command": N_("its key only runs a fixed command"),
    "key_cert_authority": N_("the line is a certificate authority, not a key"),
    "key_expired": N_("its key has expired (expiry-time)"),
    "key_from": N_("its key is tied to other addresses (from=)"),
    "key_from_no_origin": N_("its key is tied to addresses (from=) and where it comes from is not known"),
    "key_type": N_("sshd does not accept that type of key"),
    "key_rsa_size": N_("its RSA key is shorter than sshd requires"),
    "key_revoked": N_("its key is revoked"),
    "key_revoked_unknown": N_("whether its key is revoked cannot be checked"),
    "key_bad": N_("the key line cannot be read"),
    "sudo_none": N_("sudo gives it nothing equivalent to root"),
    "sudo_unknown": N_("sudo could not be asked"),
    "sudo_needs_password": N_("sudo asks for its password and it has none it can use"),
    "sudo_other_password": N_("sudo asks for another account's password (rootpw, targetpw or runaspw)"),
    "sudo_requiretty": N_("sudo needs a terminal and that way in gives none"),
    "doas_unknown": N_("what doas lets it do cannot be known here"),
    "su_password": N_("su asks for root's password"),
    "not_admin": N_("it does not administer"),
    "blocked_origin": N_("Arx blocked the address it comes from"),
    "console_ssh": N_("this server is reached over SSH and it has not logged in on the console lately"),
    "console_off": N_("no console login is running or enabled"),
    "not_baseline": N_("it was not in the accepted baseline before the incident, or it changed since"),
    "first_seal": N_("Arx started watching it recently: it counts once the baseline is accepted or after a week "
                     "without changes or incidents"),
    "error": N_("it could not be checked ({error})"),
}
FIREWALL_NOTE = N_("the firewall was not looked at")


def why_text(code: str, **kw) -> str:
    """The reason of a code, in the language of the moment (the codes with a value take theirs)."""
    if code == "shell":
        return tr("its shell does not let it in ({shell})", shell=kw.get("shell", ""))
    if code == "error":
        return tr("it could not be checked ({error})", error=kw.get("error", ""))
    return tr(WHY[code]) if code in WHY else code


# ── where things are read from ───────────────────────────────────────────────
class Env:
    """The files and commands doors reads. `root` is prepended to every path (tests); `runner(argv)` returns
    (returncode, stdout, stderr) or None when the program is not there."""

    def __init__(self, root: str = "/", runner=None, now: float | None = None, passwd=None, groups=None,
                 module_dirs=None, modules=None, stats=None):
        self.root = root
        self._runner = runner
        self._now = now
        self._passwd = passwd       # [(name, uid, gid, home, shell)] instead of NSS
        self._groups = groups       # [(name, gid, [members])] instead of NSS
        self._module_dirs = module_dirs
        self._modules = modules     # set of PAM module file names instead of looking in the module folders
        self._stats = stats or {}   # path → (mode, uid, gid): owners and modes a test cannot set without root

    def now(self) -> float:
        return time.time() if self._now is None else self._now

    def path(self, p: str) -> str:
        return p if self.root in ("", "/") else os.path.join(self.root, p.lstrip("/"))

    def read(self, p: str, limit: int = 1 << 20) -> str | None:
        """A regular file, not through a link in its last part. None if it is not there or cannot be read."""
        try:
            fd = os.open(self.path(p), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            data = os.read(fd, limit + 1)
        except OSError:
            return None
        finally:
            os.close(fd)
        if len(data) > limit:
            return None
        return data.decode("utf-8", "replace")

    def lstat(self, p: str):
        try:
            st = os.lstat(self.path(p))
        except OSError:
            return None
        fake = self._stats.get(os.path.normpath(p))
        if fake is None:
            return st
        mode, uid, gid = fake
        return os.stat_result((stat.S_IFMT(st.st_mode) | mode, st.st_ino, st.st_dev, st.st_nlink, uid, gid,
                               st.st_size, int(st.st_atime), int(st.st_mtime), int(st.st_ctime)))

    def exists(self, p: str) -> bool:
        return os.path.lexists(self.path(p))

    # what the account controls (its home, its keys) is read by fsworker: a process apart, with a deadline. A FUSE or
    # an NFS that does not answer leaves NO_ANSWER, never a thread of Arx waiting
    def user_stat(self, p: str, follow: bool = False):
        """The stat of a path the account controls; None if it is not there; NO_ANSWER if it could not be read."""
        from arx.modules import fsworker
        got = fsworker.call({"op": "stat", "path": self.path(p), "follow": follow}, deadline_s=USER_IO_S)
        if got is None:
            return NO_ANSWER
        d = got[0]
        if not d:
            return None
        fake = self._stats.get(os.path.normpath(p))
        mode, uid, gid = fake if fake else (stat.S_IMODE(d["mode"]), d["uid"], d["gid"])
        return os.stat_result((stat.S_IFMT(d["mode"]) | mode, d.get("ino", 0), d.get("dev", 0), d.get("nlink", 1),
                               uid, gid, d.get("size", 0), 0, 0, 0))

    def user_realpath(self, p: str):
        from arx.modules import fsworker
        got = fsworker.call({"op": "realpath", "path": self.path(p), "follow": True}, deadline_s=USER_IO_S)
        if got is None:
            return NO_ANSWER
        real = (got[0] or {}).get("path")
        if not real:
            return None
        if self.root not in ("", "/"):
            root = os.path.realpath(self.root)
            if not (real == root or real.startswith(root + os.sep)):
                return NO_ANSWER   # out of the test root: cannot be placed
            real = "/" + os.path.relpath(real, root).lstrip("./")
        return real

    def user_read(self, p: str, limit: int):
        """The bytes of a file the account controls (following links, as sshd does); None if it is not there;
        NO_ANSWER if it could not be read in time or is bigger than `limit`."""
        from arx.modules import fsworker
        got = fsworker.call({"op": "read", "path": self.path(p), "limit": limit + 1, "follow": True},
                            deadline_s=USER_IO_S)
        if got is None:
            return NO_ANSWER
        meta, data = got
        if not meta:
            return None
        if len(data) > limit:
            return NO_ANSWER
        return data

    def user_groups(self, user: str, gid: int) -> set[str] | None:
        """The groups of the account as the system resolves them for a login (getgrouplist: also those of sssd or
        LDAP that getgrall does not list); None if it cannot be known."""
        if self._groups is not None:
            return {n for n, g, m in self._groups if user in m or g == gid}
        import grp
        try:
            gids = os.getgrouplist(user, gid)
        except (OSError, KeyError):
            return None
        out = set()
        for g in gids:
            try:
                out.add(grp.getgrgid(g).gr_name)
            except KeyError:
                out.add(str(g))
        return out

    def run(self, argv: list[str], timeout: float = 10.0):
        if self._runner is not None:
            return self._runner(list(argv))
        from arx import runcmd
        if not runcmd.tool(argv[0]) and not os.path.isabs(argv[0]):
            return None
        try:
            r = runcmd.run(argv, capture_output=True, text=True, timeout=timeout, errors="replace")
        except (OSError, subprocess.SubprocessError):
            return None
        return r.returncode, r.stdout or "", r.stderr or ""

    def pw(self, user: str):
        if self._passwd is not None:
            return next((p for p in self._passwd if p[0] == user), None)
        import pwd
        try:
            p = pwd.getpwnam(user)
        except (KeyError, OSError):
            return None
        return p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir, p.pw_shell

    def passwd_all(self) -> list:
        if self._passwd is not None:
            return list(self._passwd)
        import pwd
        try:
            return [(p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir, p.pw_shell) for p in pwd.getpwall()]
        except OSError:
            return []

    def groups(self) -> list:
        if self._groups is not None:
            return list(self._groups)
        import grp
        try:
            return [(g.gr_name, g.gr_gid, list(g.gr_mem)) for g in grp.getgrall()]
        except OSError:
            return []

    def module_exists(self, name: str) -> bool:
        base = os.path.basename(name)
        if self._modules is not None:
            return base in self._modules
        if os.path.isabs(name):
            return self.exists(name)
        dirs = self._module_dirs or [d for pat in ("/lib/security", "/lib64/security", "/usr/lib/security",
                                                   "/usr/lib64/security", "/lib/*/security", "/usr/lib/*/security")
                                     for d in glob.glob(self.path(pat))]
        return any(os.path.exists(os.path.join(d, base)) for d in dirs)


ENV = Env()


def _days(env: Env) -> int:
    return int(env.now() // 86400)


# ── the account ──────────────────────────────────────────────────────────────
def shadow_entry(env: Env, user: str) -> list[str] | None:
    text = env.read("/etc/shadow")
    if text is None:
        return None
    for line in textlines(text):
        f = line.split(":")
        if f[0] == user and len(f) >= 8:
            return f
    return None


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def password_usable(sh: list[str] | None) -> bool:
    return bool(sh and sh[1] and sh[1][0] not in "!*")


def aging(env: Env, sh: list[str]) -> str:
    """«ok», «change» (it must change its password before it gets in) or «inactive» (the account is closed by age)."""
    last, maxd, inact = _int(sh[2]), _int(sh[4]), _int(sh[6])
    today = _days(env)
    if last == 0:
        return "change"
    if last is None or maxd is None or maxd < 0 or maxd >= 99999:
        return "ok"
    if last + maxd >= today:
        return "ok"
    if inact is not None and inact >= 0 and last + maxd + inact < today:
        return "inactive"
    return "change"


def _shell_ok(env: Env, shell: str) -> bool:
    if not shell or os.path.basename(shell) in NO_LOGIN_SHELLS:
        return False
    shells = env.read("/etc/shells")
    if shells is None:
        return False
    return shell in {ln.strip() for ln in textlines(shells) if ln.strip() and not ln.startswith("#")}


def _nologin(env: Env) -> bool:
    return env.exists("/etc/nologin") or env.exists("/run/nologin")


def groups_of(env: Env, user: str, gid: int | None = None) -> set[str]:
    """Its groups as a login gets them (getgrouplist, with NSS), and what getgrall lists, together."""
    out = set()
    for name, ggid, members in env.groups():
        if user in members or (gid is not None and ggid == gid):
            out.add(name)
    if gid is not None:
        out |= env.user_groups(user, gid) or set()
    return out


def _glob_match(value: str, pat: str) -> bool:
    """OpenSSH's match_pattern: only `*` and `?` are special (a `[` is a letter, not a set)."""
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pat)
    return re.fullmatch(rx, value, re.S) is not None


def _login_defs(env: Env) -> dict[str, str]:
    out = {}
    for line in textlines(env.read("/etc/login.defs") or ""):
        w = line.split()
        if len(w) >= 2 and not w[0].startswith("#"):
            out[w[0]] = w[1]
    return out


# ── sshd ─────────────────────────────────────────────────────────────────────
_MULTI = {"allowusers", "denyusers", "allowgroups", "denygroups", "listenaddress", "authorizedkeysfile",
          "authenticationmethods", "hostkey", "port", "acceptenv", "subsystem"}


def _sshd_exe(env: Env) -> str | None:
    for p in ("/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"):
        if env.exists(p):
            return p
    return None


OTHER_ORIGIN = "198.51.100.77"   # a second address from outside: does what sshd applies depend on where one comes from?
INSIDE_ORIGINS = ("10.0.0.1", "172.16.0.1", "192.168.0.1", "127.0.0.1", "::1")   # and from inside
ORIGIN_PROBES_MAX = 24   # the addresses sshd is asked about, at most, when where one comes from is not known
_MATCH_NOARG = {"all", "canonical", "final", "invalid-user"}
_IPISH = re.compile(r"^[0-9A-Fa-f:.*?]+$")


def _read_conf(env: Env, p: str, limit: int = 1 << 20) -> str | None:
    """A file root keeps for sshd, following links as sshd does. None if it is not there or cannot be read whole."""
    try:
        fd = os.open(env.path(p), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, limit + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if len(data) > limit else data.decode("utf-8", "replace")


def _match_criteria(env: Env) -> tuple[list[tuple[str, str]], bool]:
    """The (criterion, patterns) of every Match block of sshd's files that looks at where one comes from (Address,
    Host), with their Include followed as sshd does; and whether every file could be read."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    whole = True

    def walk(path: str, depth: int):
        nonlocal whole
        if path in seen:
            return
        if depth > 16 or len(seen) >= 128:
            whole = False
            return
        seen.add(path)
        text = _read_conf(env, path)
        if text is None:
            whole = whole and not env.exists(path)   # there and not read: what it holds is not known
            return
        for line in textlines(text):
            m = re.match(r"^\s*([A-Za-z]+)\s*(?:=\s*|\s+)(.*?)\s*$", line)
            if not m or line.lstrip().startswith("#"):
                continue
            kw, val = m.group(1).lower(), m.group(2)
            if kw == "include":
                for pat in re.findall(r'"[^"]*"|\S+', val):
                    pat = pat.strip('"')
                    pat = pat if pat.startswith("/") else "/etc/ssh/" + pat
                    for inc in sorted(glob.glob(env.path(pat))):
                        rel = inc if env.root in ("", "/") else "/" + os.path.relpath(inc, env.root)
                        walk(rel, depth + 1)
            elif kw == "match":
                toks = [t.strip('"') for t in re.findall(r'"[^"]*"|\S+', val)]
                i = 0
                while i < len(toks):
                    k, eq, v = toks[i].partition("=")
                    k = k.lower()
                    if eq:
                        i += 1
                    elif k in _MATCH_NOARG:
                        i += 1
                        continue
                    else:
                        v = toks[i + 1] if i + 1 < len(toks) else ""
                        i += 2
                    if k in ("address", "host"):
                        out.append((k, v))

    walk("/etc/ssh/sshd_config", 0)
    return out, whole


def _pattern_net(p: str):
    """The addresses an Address or Host pattern of sshd lets through, as one network; None if it is not one."""
    try:
        if "/" in p:
            return ipaddress.ip_network(p, strict=False)
        if not any(c in p for c in "*?"):
            return ipaddress.ip_network(p)
    except ValueError:
        return None
    if p == "*":
        return None
    m = re.fullmatch(r"((?:\d{1,3}\.){1,3})\*", p)   # 10.*, 192.168.1.*: whole octets, then anything
    if m:
        octs = m.group(1).rstrip(".").split(".")
        if all(int(o) <= 255 for o in octs):
            return ipaddress.ip_network(".".join(octs + ["0"] * (4 - len(octs))) + f"/{8 * len(octs)}")
    return None


def origin_probes(env: Env, cfg: dict) -> tuple[list[str], bool]:
    """The addresses sshd is asked about when where one comes from is not known: two from outside, the usual ones from
    inside, and one from each stretch of addresses the Match blocks of its files tell apart. False when those blocks
    cannot all be told apart this way (a file that cannot be read, a pattern that is not a range of addresses, Host
    with UseDNS, too many stretches)."""
    crit, exact = _match_criteria(env)
    probes = [TEST_ORIGIN, OTHER_ORIGIN, *INSIDE_ORIGINS]
    usedns = (cfg.get("usedns") or "no").lower() == "yes"
    nets: dict[int, list] = {4: [], 6: []}
    for kind, pats in crit:
        if kind == "host" and usedns:
            exact = False   # the name, not the address: it cannot be asked about
            continue
        for p in pats.split(","):
            p = p.strip().lstrip("!")
            if not p or p == "*":
                continue
            net = _pattern_net(p)
            if net is not None:
                nets[net.version].append(net)
            elif kind == "address" or _IPISH.fullmatch(p):
                exact = False   # 10.0.0.?, 10.*.0.1: not one range
    for v, lst in nets.items():
        if not lst:
            continue
        cls = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
        top = 1 << (32 if v == 4 else 128)
        cuts = sorted({0, top} | {int(n.network_address) for n in lst} | {int(n.broadcast_address) + 1 for n in lst})
        have = [int(a) for a in (ipaddress.ip_address(x) for x in probes) if a.version == v]
        for lo, hi in zip(cuts, cuts[1:]):
            if not any(lo <= a < hi for a in have):
                probes.append(str(cls(lo + 1 if lo + 1 < hi else lo)))
    if len(probes) > ORIGIN_PROBES_MAX:
        probes, exact = probes[:ORIGIN_PROBES_MAX], False
    return probes, exact


def _listeners(cfg: dict) -> list[tuple[str, int]]:
    """(local address, port) of each ListenAddress sshd says it uses."""
    out = []
    for la in cfg.get("listenaddress") or []:
        m = re.match(r"^\[?([0-9A-Fa-f:.]+)\]?:(\d+)$", la.strip())
        if m and _ip(m.group(1)) is not None:
            out.append((m.group(1), int(m.group(2))))
    return sorted(set(out)) or [("0.0.0.0", int(p)) for p in (cfg.get("port") or ["22"]) if str(p).isdigit()]


def _sshd_T(env: Env, exe: str, user: str, addr: str, laddr: str, lport: int):
    r = env.run([exe, "-T", "-C", f"user={user},host={addr},addr={addr},laddr={laddr},lport={lport}"])
    if r is None or r[0] != 0 or not (r[1] or "").strip():
        return None
    return parse_sshd_T(r[1])


def sshd_configs(env: Env, user: str, addr: str | None) -> tuple[list[dict], str | None]:
    """What sshd applies to `user` coming from `addr`, once per address and port it listens on (`sshd -T -C` with
    user, host and addr — UseDNS no, the default: the host is the address — and laddr and lport, which its Match
    blocks may ask for). ([configs], None); ([], «sshd_config_invalid») if sshd does not accept its own configuration
    (it would not start again: `sshd -t`); ([], «sshd_unknown») if it cannot be asked. Without `addr`, sshd is asked
    from each of `origin_probes`: «_alts» are the configs that differ from the first, and «addr_dependent» says that
    some address could not be asked about."""
    exe = _sshd_exe(env)
    if exe is None or not _NAME_RE.fullmatch(user):
        return [], "sshd_unknown"
    a = addr if addr and _ip(addr) is not None else TEST_ORIGIN
    first = _sshd_T(env, exe, user, a, "0.0.0.0", 22)
    if first is None:
        t = env.run([exe, "-t"])
        if t is not None and t[0] != 0:
            return [], "sshd_config_invalid"
        return [], "sshd_unknown"
    probes, exact = origin_probes(env, first) if not addr else ([a], True)
    strip = lambda c: {k: v for k, v in (c or {}).items() if not k.startswith("_")}   # noqa: E731
    out = []
    for laddr, lport in _listeners(first):
        cfg = first if (laddr, lport) == ("0.0.0.0", 22) else _sshd_T(env, exe, user, a, laddr, lport)
        if cfg is None:
            out.append({"_unknown": True, "_listener": (laddr, lport)})
            continue
        cfg = dict(cfg, _listener=(laddr, lport))
        if not addr:
            alts, unanswered = [], False
            for p in probes:
                if p == a:
                    continue
                other = _sshd_T(env, exe, user, p, laddr, lport)
                if other is None:
                    unanswered = True
                elif strip(other) != strip(cfg):
                    alts.append(dict(other, _listener=(laddr, lport), _origin=p))
            cfg["_alts"] = alts
            cfg["addr_dependent"] = unanswered or not exact
        out.append(cfg)
    return out, None


def sshd_effective(env: Env, user: str, addr: str | None) -> dict | None:
    """The first of `sshd_configs` (for whoever needs one view of sshd), or None."""
    cfgs, _why = sshd_configs(env, user, addr)
    return next((c for c in cfgs if not c.get("_unknown")), None)


def parse_sshd_T(text: str) -> dict:
    out: dict = {}
    for line in textlines(text):
        k, _sp, v = line.strip().partition(" ")
        k = k.lower()
        if not k:
            continue
        if k in _MULTI:
            out.setdefault(k, []).extend(v.split() if k not in ("authenticationmethods", "subsystem") else [v])
        else:
            out[k] = v.strip()
    if "pubkeyacceptedalgorithms" not in out and "pubkeyacceptedkeytypes" in out:
        out["pubkeyacceptedalgorithms"] = out["pubkeyacceptedkeytypes"]
    return out


def _unit_state(env: Env, unit: str) -> tuple[bool, bool] | None:
    act = env.run(["systemctl", "is-active", unit])
    if act is None:
        return None
    en = env.run(["systemctl", "is-enabled", unit])
    enabled = bool(en) and en[1].strip() in ("enabled", "enabled-runtime", "alias", "indirect")
    return act[0] == 0 and act[1].strip() == "active", enabled


SSH_UNITS = frozenset({"ssh.service", "sshd.service", "ssh.socket", "sshd.socket"})


def sshd_alive(env: Env) -> bool:
    states = [_unit_state(env, u) for u in sorted(SSH_UNITS)]
    if any(s is not None for s in states):
        return any(s and (s[0] or s[1]) for s in states)
    for d in glob.glob(env.path("/proc/[0-9]*")):     # without systemd: a root sshd running
        try:
            with open(os.path.join(d, "comm"), encoding="utf-8", errors="replace", newline="\n") as f:
                if f.read().strip() == "sshd" and os.stat(d).st_uid == 0:
                    return True
        except OSError:
            continue
    return False


def _debian_sshd(env: Env) -> bool:
    """Debian's and Ubuntu's sshd (it lets a group write the keys file when the account is the only one in it)."""
    osr = env.read("/etc/os-release") or ""
    ids = " ".join(v.strip('"') for k, _s, v in (ln.partition("=") for ln in textlines(osr)) if k in ("ID", "ID_LIKE"))
    if not re.search(r"\b(debian|ubuntu)\b", ids):
        return False
    exe = _sshd_exe(env)
    r = env.run([exe, "-V"]) if exe else None
    return bool(r) and bool(re.search(r"\b(Debian|Ubuntu)\b", (r[1] or "") + (r[2] or "")))


def _ip(s: str):
    try:
        return ipaddress.ip_address(str(s).strip("[]"))
    except ValueError:
        return None


def _pattern_match(pat: str, value: str) -> bool:
    """One OpenSSH pattern (`*` and `?`) or a CIDR against an address or a name."""
    if "/" in pat:
        try:
            net = ipaddress.ip_network(pat, strict=False)
        except ValueError:
            return False
        a = _ip(value)
        return a is not None and a.version == net.version and a in net
    return _glob_match(value, pat)


def _pattern_list(pats: list[str], value: str) -> bool | None:
    """OpenSSH's match_pattern_list: a negated pattern that matches → False; else True if one matches; None if none."""
    hit = None
    for p in pats:
        neg = p.startswith("!")
        if _pattern_match(p[1:] if neg else p, value):
            if neg:
                return False
            hit = True
    return hit


def _user_pattern(p: str, user: str, addr: str | None) -> bool | None:
    """An AllowUsers/DenyUsers pattern against the account and where it comes from; None if that depends on an origin
    that is not known."""
    u, at, h = p.partition("@")
    if not _glob_match(user, u):
        return False
    if not at:
        return True
    return None if not addr else _pattern_match(h, addr)


def sshd_allows(cfg: dict, user: str, groups: set[str], addr: str | None) -> tuple[str | None, bool]:
    """(the reason if sshd does not let the account in by name and group — DenyUsers, AllowUsers, DenyGroups,
    AllowGroups, in that order —, whether that cannot be known without the origin)."""
    deny = [_user_pattern(p, user, addr) for p in cfg.get("denyusers") or []]
    if True in deny:
        return "sshd_denyusers", False
    allow = [_user_pattern(p, user, addr) for p in cfg.get("allowusers") or []]
    if allow and True not in allow:
        return "sshd_allowusers", None in allow or None in deny
    if any(_glob_match(g, p) for p in cfg.get("denygroups") or [] for g in groups):
        return "sshd_denygroups", None in deny
    allow_g = cfg.get("allowgroups") or []
    if allow_g and not any(_glob_match(g, p) for p in allow_g for g in groups):
        return "sshd_allowgroups", None in deny
    return None, None in deny


def _loopback_only(cfg: dict) -> bool:
    la = cfg.get("listenaddress") or []
    hosts = [re.sub(r":\d+$", "", a).strip("[]") for a in la]
    ips = [_ip(h) for h in hosts]
    return bool(ips) and all(i is not None and i.is_loopback for i in ips)


# ── keys ─────────────────────────────────────────────────────────────────────
def _split_options(line: str) -> tuple[str, str]:
    from arx.modules import cfgsem
    return cfgsem._split_options(line)


def _options(opts: str) -> dict[str, str | None]:
    from arx.modules import cfgsem
    out: dict[str, str | None] = {}
    for o in cfgsem._split_csv(opts):
        k, eq, v = o.strip().partition("=")
        out[k.strip().lower()] = v.strip().strip('"') if eq else None
    return out


_KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
              "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ssh-dss")


def parse_key_line(line: str) -> dict | None:
    """{type, blob, options} of one authorized_keys line, or None if it is not a key line."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None
    words = line.split()
    opts = ""
    if words[0] not in _KEY_TYPES:
        opts, rest = _split_options(line)
        words = rest.split()
    if len(words) < 2 or words[0] not in _KEY_TYPES:
        return {"bad": True}
    try:
        blob = base64.b64decode(words[1], validate=True)
    except (binascii.Error, ValueError):
        return {"bad": True}
    inner = _ssh_string(blob, 0)
    if inner is None or inner[0] != words[0].encode():
        return {"bad": True}
    return {"type": words[0], "blob": blob, "options": _options(opts) if opts else {}}


def _ssh_string(blob: bytes, off: int) -> tuple[bytes, int] | None:
    if off + 4 > len(blob):
        return None
    n = struct.unpack(">I", blob[off:off + 4])[0]
    if off + 4 + n > len(blob):
        return None
    return blob[off + 4:off + 4 + n], off + 4 + n


def rsa_bits(blob: bytes) -> int | None:
    t = _ssh_string(blob, 0)
    e = _ssh_string(blob, t[1]) if t else None
    n = _ssh_string(blob, e[1]) if e else None
    if not n:
        return None
    return int.from_bytes(n[0], "big").bit_length()


def _expired(value: str, env: Env) -> bool:
    """OpenSSH expiry-time: YYYYMMDD[HHMM[SS]], local time, or UTC with a final Z."""
    v = value.strip()
    utc = v.endswith(("Z", "z"))
    v = v.rstrip("Zz")
    fmt = {8: "%Y%m%d", 12: "%Y%m%d%H%M", 14: "%Y%m%d%H%M%S"}.get(len(v))
    if not fmt or not v.isdigit():
        return True
    try:
        tm = time.strptime(v, fmt)
    except ValueError:
        return True
    t = calendar.timegm(tm) if utc else time.mktime(tm)
    return t <= env.now()


def _type_accepted(cfg: dict, ktype: str) -> bool:
    algs = cfg.get("pubkeyacceptedalgorithms")
    if not algs:
        return True
    acc = {a.strip() for a in algs.split(",")}
    if ktype == "ssh-rsa":
        return bool(acc & {"ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"})
    return ktype in acc


def _revoked(env: Env, cfg: dict, key: dict) -> bool | None:
    """True / False, or None if a revocation list is set and cannot be checked."""
    path = (cfg.get("revokedkeys") or "none").strip()
    if path.lower() == "none":
        return False
    text = env.read(path)
    if text is not None and "SSHKRL" not in text[:8]:
        mine = base64.b64encode(key["blob"]).decode()
        return any(len(ln.split()) >= 2 and mine in ln.split() for ln in textlines(text))
    line = f"{key['type']} {base64.b64encode(key['blob']).decode()}\n"
    import tempfile
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pub", delete=False) as f:
            f.write(line)
            tmp = f.name
    except OSError:
        return None
    try:
        r = env.run(["ssh-keygen", "-Q", "-f", env.path(path), tmp])
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    if r is None:
        return None
    out = (r[1] or "") + (r[2] or "")
    if "REVOKED" in out:
        return True
    return False if r[0] == 0 else None


def _expand(tok: str, user: str, home: str) -> str:
    out = tok.replace("%%", "\0").replace("%h", home).replace("%u", user).replace("\0", "%")
    return out if out.startswith("/") else os.path.join(home, out)


def _private_group(env: Env, gid: int, user: str) -> bool:
    """A group whose only member is the account, counting who has it as primary group."""
    members = set()
    for name, ggid, mem in env.groups():
        if ggid == gid:
            members |= set(mem)
    members |= {p[0] for p in env.passwd_all() if p[2] == gid}
    return members <= {user}


def _secure(env: Env, path: str, user: str, uid: int, home: str, debian: bool) -> str | None:
    """sshd's StrictModes on the file and every folder up to the home (or to / outside it), by the real path (sshd
    follows a link and checks where it leads): None if it is fine, the reason if sshd would ignore the file,
    «keys_unknown» if it could not be looked at in time."""
    p = os.path.normpath(path)
    chain = [p]
    d = os.path.dirname(p)
    home_n = os.path.normpath(home)
    while True:
        chain.append(d)
        if d == home_n or d == "/" or not d:
            break
        d = os.path.dirname(d)
    for comp in chain:
        st = env.user_stat(comp)
        if st is NO_ANSWER:
            return "keys_unknown"
        if st is None:
            return "strictmodes"
        if st.st_uid not in (0, uid):
            return "strictmodes"
        if st.st_mode & 0o002:
            return "strictmodes"
        if st.st_mode & 0o020:
            if not debian:
                return "strictmodes_unmeasured"
            if not _private_group(env, st.st_gid, user):
                return "strictmodes"
    return None


def _from_matches(pats: list[str], origin: str | None) -> bool | None:
    """A key's from= against where it comes from; without an origin, True only for a list that lets in from anywhere,
    else None (it cannot be known)."""
    if origin:
        return bool(_pattern_list(pats, origin))
    if pats and all(p == "*" for p in pats):
        return True
    return None


def usable_keys(env: Env, user: str, uid: int, home: str, cfg: dict,
                origin: str | None) -> tuple[list[dict], str | None, str]:
    """(the keys sshd would take for this account and that give a session, each with «notty» and «file»; the reason
    of a door that is there but cannot be counted as one — a forced command, a certificate authority, from= without
    knowing the origin, keys from a command or a CA, a file that could not be read in time —, or None; the reason if
    there is none). A keys file is read whole (by fsworker, with a deadline): past KEYS_MAX_BYTES it is unknown."""
    files = cfg.get("authorizedkeysfile") or [".ssh/authorized_keys", ".ssh/authorized_keys2"]
    strict = (cfg.get("strictmodes") or "yes").lower() != "no"
    debian = _debian_sshd(env) if strict else False
    min_rsa = _int(cfg.get("requiredrsasize")) or 1024
    keys: list[dict] = []
    unknown = None
    for k in ("authorizedkeyscommand", "trustedusercakeys", "authorizedprincipalsfile",
              "authorizedprincipalscommand"):
        if (cfg.get(k) or "none").strip().lower() != "none":
            unknown = "keys_from_elsewhere"
    why = "no_keys"
    for tok in files:
        if tok.lower() == "none":
            continue
        path = _expand(tok, user, home)
        real = env.user_realpath(path)
        if real is NO_ANSWER:
            unknown = "keys_unknown"
            continue
        if real is None:
            continue
        data = env.user_read(real, KEYS_MAX_BYTES)
        if data is NO_ANSWER:
            unknown = "keys_unknown"
            continue
        if data is None:
            continue
        if strict:
            bad = _secure(env, real, user, uid, home, debian)
            if bad == "keys_unknown":
                unknown = bad
                continue
            if bad:
                why = bad
                continue
        for raw in data.split(b"\n"):
            k = parse_key_line(raw[:KEY_LINE_PARSE].decode("utf-8", "replace"))
            if k is None:
                continue
            if k.get("bad"):
                if len(raw) > KEY_LINE_PARSE:
                    unknown = "keys_unknown"   # its options go past what is read of a line: it cannot be placed
                why = "key_bad"
                continue
            o = k["options"]
            if "expiry-time" in o and _expired(o["expiry-time"] or "", env):
                why = "key_expired"
                continue
            if not _type_accepted(cfg, k["type"]):
                why = "key_type"
                continue
            if k["type"] == "ssh-rsa" and (rsa_bits(k["blob"]) or 0) < min_rsa:
                why = "key_rsa_size"
                continue
            if "from" in o:
                hit = _from_matches([p.strip() for p in (o["from"] or "").split(",") if p.strip()], origin)
                if hit is None:
                    unknown = "key_from_no_origin"
                    continue
                if not hit:
                    why = "key_from"
                    continue
            rev = _revoked(env, cfg, k)
            if rev is True:
                why = "key_revoked"
                continue
            if rev is None:
                unknown = "key_revoked_unknown"
                continue
            if "command" in o:
                unknown = "key_forced_command"   # it gets in, to run that: a door, not one to administer
                continue
            if "cert-authority" in o or "principals" in o:
                unknown = "key_cert_authority"   # whoever has a certificate of that authority gets in
                continue
            notty = ("restrict" in o and "pty" not in o) or "no-pty" in o
            keys.append({**k, "notty": notty, "file": path,
                         "fp": hashlib.sha256(k["blob"]).hexdigest()})
    return keys, unknown, why


# ── PAM ──────────────────────────────────────────────────────────────────────
_KEYWORD_ACTIONS = {
    "required": {"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore", "default": "bad"},
    "requisite": {"success": "ok", "new_authtok_reqd": "ok", "ignore": "ignore", "default": "die"},
    "sufficient": {"success": "done", "new_authtok_reqd": "done", "default": "ignore"},
    "optional": {"success": "ok", "new_authtok_reqd": "ok", "default": "ignore"},
}
_PAM_TYPES = ("auth", "account", "session", "password")
_NEUTRAL = {"pam_env.so", "pam_limits.so", "pam_keyinit.so", "pam_loginuid.so", "pam_selinux.so", "pam_motd.so",
            "pam_mail.so", "pam_lastlog.so", "pam_lastlog2.so", "pam_umask.so", "pam_systemd.so", "pam_namespace.so",
            "pam_tty_audit.so", "pam_mkhomedir.so", "pam_oddjob_mkhomedir.so", "pam_xauth.so", "pam_gnome_keyring.so",
            "pam_cap.so", "pam_group.so", "pam_issue.so", "pam_echo.so", "pam_warn.so", "pam_faildelay.so",
            "pam_canonicalize_user.so", "pam_keyring.so", "pam_systemd_loadkey.so", "pam_debug.so",
            "pam_pwquality.so", "pam_pwhistory.so", "pam_cracklib.so", "pam_gnome_keyring.so", "pam_kwallet5.so",
            "pam_fprintd.so", "pam_u2f.so", "pam_sss_gss.so", "pam_timestamp.so", "pam_rootok.so"}


def _pam_tokens(line: str) -> list[str]:
    out, cur, depth = [], [], 0
    for ch in line:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        if ch in " \t" and depth == 0:
            if cur:
                out.append("".join(cur))
                cur = []
            continue
        cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def _pam_lines(env: Env, service: str, _depth: int = 0) -> list[tuple] | None:
    """(type, silent, control, module, args) of a PAM service file, with continuations joined. None if unreadable."""
    if _depth > 16 or "/" in service:
        return None
    text = env.read(f"/etc/pam.d/{service}")
    if text is None:
        return None
    out: list[tuple] = []
    joined = text.replace("\\\n", " ")
    for raw in textlines(joined):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("@include"):
            w = line.split()
            out.append(("@include", False, "include", w[1] if len(w) > 1 else "", []))
            continue
        t = _pam_tokens(line)
        if len(t) < 2:
            continue
        typ, silent = t[0].lower(), False
        if typ.startswith("-"):
            typ, silent = typ[1:], True
        if typ not in _PAM_TYPES:
            continue
        out.append((typ, silent, t[1], t[2] if len(t) > 2 else "", t[3:]))
    return out


def _actions(control: str) -> dict | None:
    c = control.strip()
    if c in _KEYWORD_ACTIONS:
        return _KEYWORD_ACTIONS[c]
    if c.startswith("[") and c.endswith("]"):
        out = {}
        for pair in c[1:-1].split():
            k, _e, v = pair.partition("=")
            out[k.strip().lower()] = v.strip().lower()
        return out
    return None


def _stack(env: Env, service: str, typ: str, depth: int = 0) -> list | None:
    """The modules of `typ` for `service`, with include flattened and substack nested: [("mod", silent, actions,
    module, args) | ("sub", actions, [..])]. None if a file of the stack cannot be read or understood."""
    lines = _pam_lines(env, service, depth)
    if lines is None:
        if service == "other" or depth > 0:
            return None
        return _stack(env, "other", typ, depth + 1)
    out: list = []
    for ltyp, silent, control, module, args in lines:
        if ltyp == "@include":
            sub = _stack(env, module, typ, depth + 1)
            if sub is None:
                return None
            out += sub
            continue
        if ltyp != typ:
            continue
        if control in ("include", "substack"):
            sub = _stack(env, module, typ, depth + 1)
            if sub is None:
                return None
            if control == "include":
                out += sub
            else:
                out.append(("sub", sub))
            continue
        acts = _actions(control)
        if acts is None:
            return None
        out.append(("mod", silent, acts, module, args))
    return out


class _Ctx:
    def __init__(self, env: Env, user: str, uid: int, gid: int, shell: str, sh: list | None, service: str,
                 rhost: str | None, password: bool):
        self.env, self.user, self.uid, self.gid, self.shell, self.sh = env, user, uid, gid, shell, sh
        self.service, self.rhost, self.password = service, rhost, password


def _module_result(ctx: _Ctx, typ: str, module: str, args: list[str]) -> str:
    """The result code a module gives for this account: success, ignore, user_unknown, auth_err, perm_denied,
    acct_expired, new_authtok_reqd, module_unknown, or «?» (it cannot be known here)."""
    env = ctx.env
    base = os.path.basename(module)
    if not base.endswith(".so"):
        base += ".so"
    if not env.module_exists(module if module.endswith(".so") else module + ".so"):
        return "module_unknown"
    if base == "pam_permit.so":
        return "success"
    if base == "pam_deny.so":
        return "auth_err" if typ == "auth" else "perm_denied"
    if base == "pam_unix.so":
        if typ == "auth":
            return "success" if ctx.password and password_usable(ctx.sh) else "auth_err"
        if typ == "account":
            if ctx.sh is None:
                return "user_unknown"
            exp = _int(ctx.sh[7])
            if exp is not None and exp <= _days(env):
                return "acct_expired"
            a = aging(env, ctx.sh)
            return {"ok": "success", "change": "new_authtok_reqd", "inactive": "acct_expired"}[a]
        return "success"
    if base == "pam_nologin.so":   # /etc/nologin with an account other than root was already a «no» (check)
        return "success" if "successok" in args else "ignore"
    if base == "pam_localuser.so":
        passwd = env.read("/etc/passwd") or ""
        return "success" if any(ln.split(":", 1)[0] == ctx.user for ln in textlines(passwd)) else "perm_denied"
    if base == "pam_usertype.so":
        defs = _login_defs(env)
        sys_max = _int(defs.get("SYS_UID_MAX")) or 999
        system = ctx.uid <= sys_max
        if "issystem" in args:
            return "success" if system else "auth_err"
        if "isregular" in args:
            return "success" if not system else "auth_err"
        return "?"
    if base == "pam_succeed_if.so":
        return _succeed_if(ctx, args)
    if base == "pam_sss.so":
        passwd = env.read("/etc/passwd") or ""
        local = any(ln.split(":", 1)[0] == ctx.user for ln in textlines(passwd))
        return "user_unknown" if local else "?"
    if base == "pam_systemd_home.so":
        return "user_unknown"
    if base == "pam_faillock.so":
        if typ != "auth":
            return "success"
        tally = env.lstat(f"/var/run/faillock/{ctx.user}") or env.lstat(f"/run/faillock/{ctx.user}")
        return "success" if tally is None or tally.st_size == 0 else "?"
    if base == "pam_sepermit.so":
        conf = env.read("/etc/security/sepermit.conf") or ""
        listed = [ln for ln in textlines(conf) if ln.strip() and not ln.lstrip().startswith("#")]
        return "?" if listed else "ignore"
    if base == "pam_access.so":
        return _access(ctx, args)
    if base == "pam_listfile.so":
        return _listfile(ctx, args)
    if base == "pam_shells.so":
        return "success" if _shell_ok(env, ctx.shell) else "auth_err"
    if base == "pam_time.so":
        conf = env.read("/etc/security/time.conf") or ""
        rules = [ln for ln in textlines(conf) if ln.strip() and not ln.lstrip().startswith("#")]
        return "?" if rules else "success"
    if base == "pam_securetty.so":
        return "success" if ctx.uid != 0 else "?"
    if base in _NEUTRAL:
        return "success" if typ != "auth" or base != "pam_rootok.so" else "auth_err"
    return "?"


_SUCC_OPS = ("=", "!=", "<", "<=", ">", ">=", "eq", "ne", "lt", "le", "gt", "ge", "=~", "!~", "ingroup",
             "notingroup", "in", "notin")


def _succeed_if(ctx: _Ctx, args: list[str]) -> str:
    words = [a for a in args if a not in ("quiet", "quiet_fail", "quiet_success", "debug", "use_uid", "audit")]
    i, results = 0, []
    while i < len(words):
        field, op = words[i], words[i + 1] if i + 1 < len(words) else ""
        val = words[i + 2] if i + 2 < len(words) else None
        if op not in _SUCC_OPS or val is None:
            return "?"
        i += 3
        if field == "user":
            v = ctx.user
        elif field == "uid":
            v = ctx.uid
        elif field == "gid":
            v = ctx.gid
        elif field == "shell":
            v = ctx.shell
        elif field == "service":
            v = ctx.service
        elif field == "rhost" and ctx.rhost:
            v = ctx.rhost
        else:
            return "?"
        if op in ("ingroup", "notingroup"):
            r = val in groups_of(ctx.env, ctx.user, ctx.gid)
            results.append(r if op == "ingroup" else not r)
        elif op in ("in", "notin"):
            r = str(v) in val.split(":")
            results.append(r if op == "in" else not r)
        elif op in ("=~", "!~"):
            r = fnmatch.fnmatchcase(str(v), val)
            results.append(r if op == "=~" else not r)
        elif isinstance(v, int) or op in ("<", "<=", ">", ">=", "lt", "le", "gt", "ge"):
            a, b = _int(v), _int(val)
            if a is None or b is None:
                return "?"
            results.append({"<": a < b, "lt": a < b, "<=": a <= b, "le": a <= b, ">": a > b, "gt": a > b,
                            ">=": a >= b, "ge": a >= b, "=": a == b, "eq": a == b, "!=": a != b,
                            "ne": a != b}[op])
        else:
            results.append((str(v) == val) if op in ("=", "eq") else (str(v) != val))
    if not results:
        return "?"
    return "success" if all(results) else "auth_err"


def _access(ctx: _Ctx, args: list[str]) -> str:
    conf_path = next((a.split("=", 1)[1] for a in args if a.startswith("accessfile=")), "/etc/security/access.conf")
    text = ctx.env.read(conf_path)
    if text is None:
        return "?"
    origin = ctx.rhost or ("LOCAL" if ctx.service == "login" else None)
    groups = groups_of(ctx.env, ctx.user, ctx.gid)
    for raw in textlines(text):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(":", 2)
        if len(parts) != 3:
            return "?"
        perm, users, origins = (p.strip() for p in parts)
        u = _access_list(users, lambda it: it == "ALL" or it == ctx.user or (it.startswith("(") and it.strip("()")
                                                                                  in groups) or it in groups)
        if u is None:
            return "?"
        if not u:
            continue
        o = _access_list(origins, lambda it: _access_origin(it, origin))
        if o is None:
            return "?"
        if not o:
            continue
        return "success" if perm == "+" else "perm_denied"
    return "success"


def _access_list(field: str, match) -> bool | None:
    words = field.split()
    if "EXCEPT" in words:
        i = words.index("EXCEPT")
        a, b = _access_list(" ".join(words[:i]), match), _access_list(" ".join(words[i + 1:]), match)
        if a is None or b is None:
            return None
        return a and not b
    hit = False
    for w in words:
        if w.startswith("@"):
            return None
        r = match(w)
        if r is None:
            return None
        hit = hit or r
    return hit


def _access_origin(item: str, origin: str | None) -> bool | None:
    if item == "ALL":
        return True
    if origin is None:
        return None
    if item == "LOCAL":
        return origin == "LOCAL"
    if origin == "LOCAL":
        return False
    if "/" in item or _ip(item) is not None or item.endswith("."):
        if item.endswith("."):
            return origin.startswith(item)
        return _pattern_match(item, origin)
    return None   # a host name, a tty or a netgroup: cannot be decided here


def _listfile(ctx: _Ctx, args: list[str]) -> str:
    opts = dict(a.split("=", 1) for a in args if "=" in a)
    item, sense, path = opts.get("item"), opts.get("sense"), opts.get("file")
    if item not in ("user", "group", "shell") or sense not in ("allow", "deny") or not path:
        return "?"
    text = ctx.env.read(path)
    if text is None:
        return "?"
    entries = {ln.strip() for ln in textlines(text) if ln.strip()}
    if item == "user":
        hit = ctx.user in entries
    elif item == "group":
        hit = bool(groups_of(ctx.env, ctx.user, ctx.gid) & entries)
    else:
        hit = ctx.shell in entries
    if sense == "allow":
        return "success" if hit else "auth_err"
    return "auth_err" if hit else "success"


def _dispatch(ctx: _Ctx, typ: str, stack: list, unknowns: dict, path: str = "") -> tuple[str, str]:
    """Linux-PAM's dispatch over one stack (with `unknowns` deciding the «?» modules): (impression, status)."""
    impression, status = "undef", "must_fail"
    i = 0
    while i < len(stack):
        item = stack[i]
        key = f"{path}/{i}"
        if item[0] == "sub":
            imp, st = _dispatch(ctx, typ, item[1], unknowns, key)
            rv = st if imp == "positive" else (st if st not in ("success",) else "must_fail")
            acts = _KEYWORD_ACTIONS["required"]
        else:
            _k, _silent, acts, module, args = item
            rv = _module_result(ctx, typ, module, args)
            if rv == "?":
                rv = unknowns.get(key, "success")
        act = acts.get(rv) or acts.get("default") or "bad"
        if act == "reset":
            impression, status = "undef", "must_fail"
        elif act in ("ok", "done"):
            if (impression == "undef" or (impression == "positive" and status == "success")) and rv != "ignore":
                impression, status = "positive", rv
            if impression != "negative" and act == "done":
                return impression, status
        elif act in ("bad", "die"):
            if impression != "negative":
                impression, status = "negative", rv
            if act == "die":
                return impression, status
        elif act == "ignore":
            pass
        elif act.isdigit():
            i += int(act)
        i += 1
    return impression, status


def _unknown_keys(ctx: _Ctx, typ: str, stack: list, path: str = "") -> list[str]:
    out = []
    for i, item in enumerate(stack):
        key = f"{path}/{i}"
        if item[0] == "sub":
            out += _unknown_keys(ctx, typ, item[1], key)
        elif _module_result(ctx, typ, item[3], item[4]) == "?":
            out.append(key)
    return out


def pam_decides(ctx: _Ctx, types: tuple[str, ...]) -> tuple[str, str | None]:
    """(YES | NO | UNKNOWN, status) of running these PAM stacks for the account: «status» is the last result, so a
    caller sees «new_authtok_reqd»."""
    last = None
    for typ in types:
        stack = _stack(ctx.env, ctx.service, typ)
        if stack is None:
            return UNKNOWN, None
        keys = _unknown_keys(ctx, typ, stack)
        if len(keys) > 8:
            return UNKNOWN, None
        outcomes = set()
        st_seen = None
        for mask in range(1 << len(keys)):
            unknowns = {k: ("success" if mask >> n & 1 else "auth_err") for n, k in enumerate(keys)}
            imp, st = _dispatch(ctx, typ, stack, unknowns)
            ok = imp == "positive" and st in ("success", "new_authtok_reqd")
            outcomes.add(ok)
            st_seen = st if ok else st_seen
        if outcomes == {False}:
            return NO, typ
        if outcomes != {True}:
            return UNKNOWN, None
        if st_seen == "new_authtok_reqd":
            last = "new_authtok_reqd"
    return YES, last


# ── administering once in ────────────────────────────────────────────────────
def admin_way(env: Env, user: str, uid: int, gid: int, shell: str, sh: list | None, notty: bool) -> dict:
    """How it gets root once in: {"via", "state", "why"}."""
    if uid == 0 and user == "root":
        return {"via": "root", "state": YES, "why": None}
    r = env.run(["sudo", "-n", "-l", "-U", user])
    if r is not None and "may run the following" in (r[1] or ""):
        from arx.modules import admins
        grants = admins.sudo_root_grants(r[1])
        flags = admins.sudo_default_flags(r[1])
        if grants:
            if notty and "requiretty" in flags and "!requiretty" not in flags:
                return {"via": "sudo", "state": NO, "why": "sudo_requiretty"}
            if any(g["nopasswd"] for g in grants) or "!authenticate" in flags:
                return {"via": "sudo", "state": YES, "why": None, "password": False}
            if flags & {"rootpw", "targetpw", "runaspw"}:
                return {"via": "sudo", "state": UNKNOWN, "why": "sudo_other_password"}
            if not password_usable(sh):
                return {"via": "sudo", "state": NO, "why": "sudo_needs_password"}
            ctx = _Ctx(env, user, uid, gid, shell, sh, "sudo", None, True)
            st, _ = pam_decides(ctx, ("auth",))
            return {"via": "sudo", "state": st, "why": None if st == YES else ("pam_auth" if st == NO else
                                                                                "pam_unknown"), "password": True}
    doas = _doas(env, user, uid, gid, sh)
    if doas is not None:
        return doas
    if r is None:
        return {"via": "sudo", "state": UNKNOWN, "why": "sudo_unknown"}
    if _su_trust(env, user, gid):
        return {"via": "su-trust", "state": YES, "why": None}
    return {"via": "sudo", "state": NO, "why": "sudo_none"}


def _doas(env: Env, user: str, uid: int, gid: int, sh: list | None) -> dict | None:
    text = env.read("/etc/doas.conf")
    if text is None:
        return None
    mine = None
    groups = groups_of(env, user, gid)
    for raw in textlines(text):
        w = raw.split("#", 1)[0].split()
        if not w or w[0] not in ("permit", "deny"):
            continue
        opts, rest = set(), w[1:]
        while rest and rest[0] in ("nopass", "nolog", "persist", "keepenv", "setenv") or (rest and rest[0].startswith("{")):
            opts.add(rest.pop(0))
        if not rest:
            continue
        ident = rest[0]
        hit = ident == user or (ident.startswith(":") and ident[1:] in groups)
        as_root = "as" not in rest or (rest.index("as") + 1 < len(rest) and rest[rest.index("as") + 1] == "root")
        if hit and as_root and "cmd" not in rest:
            mine = (w[0], "nopass" in opts)
    if mine is None or mine[0] == "deny":
        return None
    if mine[1]:
        return {"via": "doas", "state": YES, "why": None, "password": False}
    return {"via": "doas", "state": YES if password_usable(sh) else NO,
            "why": None if password_usable(sh) else "sudo_needs_password", "password": True}


def _su_trust(env: Env, user: str, gid: int) -> bool:
    text = env.read("/etc/pam.d/su") or ""
    groups = groups_of(env, user, gid)
    for raw in textlines(text):
        line = raw.split("#", 1)[0]
        if "pam_wheel.so" in line and "trust" in line.split() and "sufficient" in line.split():
            g = next((a.split("=", 1)[1] for a in line.split() if a.startswith("group=")), "wheel")
            if g in groups:
                return True
    return False


# ── the baseline: what was there before the incident ─────────────────────────
class Baseline:
    """What the accepted baseline says about an account, for «a door the intruder opened is not a door»."""

    def __init__(self, base: dict | None, since: float, env: Env, incidents=None):
        self.base = base or {}
        self.files = self.base.get("integrity_files") or {}
        self.since = since
        self.env = env
        self._incidents = incidents

    def _state_ok(self, path: str) -> str | None:
        s = self.files.get(path)
        if not isinstance(s, dict) or not s.get("ok"):
            return "not_baseline"
        at = float(s.get("at") or 0)
        if at >= self.since:
            return "not_baseline"
        if s.get("adopted") and not self._settled(at):
            return "first_seal"
        return None

    def _settled(self, at: float) -> bool:
        """A first seal counts after FIRST_SEAL_DAYS without incidents between it and the start of this one (the
        incident being handled, at `since`, is always after the seal: it does not count)."""
        if self.since - at < FIRST_SEAL_DAYS * 86400:
            return False
        return _incidents_between(self._incidents, at, self.since) is False

    def _canon_has(self, path: str, line: str) -> bool:
        s = self.files.get(path) or {}
        canon = s.get("canon") or []
        flat = {" ".join(c) if isinstance(c, (list, tuple)) else str(c) for c in canon}
        return " ".join(line.split()) in flat

    def account(self, user: str) -> str | None:
        bad = self._state_ok("/etc/passwd")
        if bad:
            return bad
        now_line = next((ln for ln in textlines(self.env.read("/etc/passwd") or "") if ln.split(":", 1)[0] == user),
                        None)
        return None if now_line and self._canon_has("/etc/passwd", now_line) else "not_baseline"

    def key(self, user: str, key: dict) -> str | None:
        path = key.get("file") or ""
        bad = self._state_ok(path)
        if bad:
            return bad
        s = self.files.get(path) or {}
        fps = {str(e[2]) for e in (s.get("canon") or []) if isinstance(e, (list, tuple)) and len(e) >= 4
               and e[0] == "key"}
        from arx.modules import cfgsem
        line = f"{key['type']} {base64.b64encode(key['blob']).decode()}"
        k = cfgsem._key_at(line.split())
        return None if k and k[1] in fps else "not_baseline"

    def _seal_ok(self, field: str, name: str, value: str | None) -> str | None:
        s = (self.base.get(field) or {}).get(name)
        if not isinstance(s, dict) or not value or not hmac.compare_digest(str(s.get("m") or ""), str(value)):
            return "not_baseline"
        at = float(s.get("at") or 0)
        if at >= self.since:
            return "not_baseline"
        if s.get("adopted") and not self._settled(at):
            return "first_seal"
        return None

    def membership(self, user: str, gid: int) -> str | None:
        """Every group it is in now was sealed, as it is, before the incident."""
        now = group_lines(self.env)
        for g in sorted(groups_of(self.env, user, gid)):
            bad = self._seal_ok("group_seal", g, now.get(g))
            if bad:
                return bad
        return None

    def sudo(self) -> str | None:
        paths = [p for p, s in self.files.items() if isinstance(s, dict) and s.get("g") in ("sudoers", "sudoers_d")]
        if "/etc/sudoers" not in paths:
            return "not_baseline"
        for p in paths:
            bad = self._state_ok(p)
            if bad:
                return bad
        now = set(glob.glob(self.env.path("/etc/sudoers.d/*")))
        known = {self.env.path(p) for p in paths}
        if now - known:
            return "not_baseline"
        return None

    def password(self, user: str, mark: str | None) -> str | None:
        return self._seal_ok("shadow_marks", user, mark)


# ── putting it together ──────────────────────────────────────────────────────
def _result(user: str, ways: list[dict], admin: dict, notes: list[str] | None = None) -> dict:
    door = any(w["state"] == YES for w in ways) and admin["state"] == YES
    maybe = door or ((any(w["state"] in (YES, UNKNOWN) for w in ways)) and admin["state"] in (YES, UNKNOWN))
    return {"user": user, "ways": ways, "admin": admin, "state": YES if door else (UNKNOWN if maybe else NO),
            "notes": notes or []}


def _blocked_origins() -> set[str]:
    try:
        from arx.modules.response import blocking
        return {str((b.get("revert") or {}).get("ip")) for b in blocking._load_blocks()
                if isinstance(b.get("revert"), dict) and (b.get("revert") or {}).get("ip")}
    except Exception:  # noqa: BLE001 - without the blocks, none counts as blocked
        return set()


def _console_logins(env: Env, user: str) -> bool:
    """Did it really log in on a console in the last CONSOLE_DAYS days (wtmp through `last`, or the journal)?"""
    r = env.run(["last", "-F", "-w", "-s", f"-{CONSOLE_DAYS}days", user])
    if r is not None and r[0] == 0:
        for ln in textlines(r[1] or ""):
            w = ln.split()
            if len(w) >= 2 and w[0] == user and re.match(r"^(tty\d+|ttyS\d+|ttyAMA\d+|hvc\d+|console)$", w[1]):
                return True
    j = env.run(["journalctl", "-q", "-o", "cat", "--since", f"-{CONSOLE_DAYS}d", "_COMM=login"])
    if j is not None and j[0] == 0:
        pat = re.compile(rf"session opened for user {re.escape(user)}\b")
        return any(pat.search(ln) for ln in textlines(j[1] or ""))
    return False


def check(user: str, origin: str | None = None, since: float | None = None, base: dict | None = None,
          env: Env | None = None, mark: str | None = None, incidents=None, blocked: set | None = None,
          after: dict | None = None) -> dict:
    """Can `user` get in today and administer? See the module's text. With `since`, only what the accepted baseline
    `base` had before that time counts (`mark` is the current shadow mark of the account). `after` is what a plan
    would leave done: {"locked": {users}, "keys_removed": {(file, fp)}, "groups_removed": {(user, group)},
    "units_off": {units}}."""
    env = env or ENV
    try:
        return _check(env, user, origin, since, base, mark, incidents, blocked, after or {})
    except Exception as e:  # noqa: BLE001 - doors never fails: what cannot be checked is unknown
        return _result(user, [{"via": "ssh-key", "state": UNKNOWN, "why": "error", "error": type(e).__name__}],
                       {"via": "sudo", "state": UNKNOWN, "why": "error"})


_RANK = {NO: 0, UNKNOWN: 1, YES: 2}


def _origin_ways(env, cfg, user, uid, gid, home, shell, sh, origin, bl, mark_base, after) -> list[dict]:
    """`_ssh_ways` of one listener from each address sshd was asked about: a way that is not the same from all of them
    is «unknown» (it depends on where one comes from)."""
    first = _ssh_ways(env, cfg, user, uid, gid, home, shell, sh, origin, bl, mark_base, after)
    alts = [_ssh_ways(env, alt, user, uid, gid, home, shell, sh, origin, bl, mark_base, after)
            for alt in cfg.get("_alts") or ()]
    if not alts:
        return first
    out = []
    for via in ("ssh-key", "ssh-password"):
        mine = next((w for w in first if w["via"] == via), None)
        states = {next((w["state"] for w in got if w["via"] == via), NO) for got in [first, *alts]}
        if len(states) > 1:
            out.append({"via": via, "state": UNKNOWN, "why": "depends_on_origin"})
        elif mine is not None:
            out.append(mine)
    return out


def _ssh_ways(env, cfg, user, uid, gid, home, shell, sh, origin, bl, mark_base, after) -> list[dict]:
    """The key way and the password way through one listener of sshd (one `sshd -T -C`)."""
    if cfg.get("_unknown"):
        return [{"via": "ssh-key", "state": UNKNOWN, "why": "sshd_unknown"}]
    if _loopback_only(cfg):
        return [{"via": "ssh-key", "state": NO, "why": "sshd_loopback"}]
    out: list[dict] = []
    pw_ok = password_usable(sh)
    grs = groups_of(env, user, gid)
    removed = {g for (u, g) in (after.get("groups_removed") or ()) if u == user}
    refusal, dep = sshd_allows(cfg, user, grs - removed, origin)
    usepam = (cfg.get("usepam") or "yes").lower() != "no"
    prl = (cfg.get("permitrootlogin") or "prohibit-password").lower()
    notty_all = (cfg.get("permittty") or "yes").lower() == "no"
    if refusal:
        return [{"via": "ssh-key", "state": UNKNOWN if dep else NO, "why": "depends_on_origin" if dep else refusal}]
    if not usepam and sh[1].startswith("!"):
        return [{"via": "ssh-key", "state": NO, "why": "usepam_no_locked"}]
    pam_state, pam_status = (YES, None)
    if usepam:
        ctx = _Ctx(env, user, uid, gid, shell, sh, "sshd", origin, False)
        pam_state, pam_status = pam_decides(ctx, ("account", "session"))
        if pam_state == NO and pam_status == "account" and aging(env, sh) == "inactive":
            pam_state, pam_status = NO, "inactive"
    methods = _methods(cfg)
    pa = (cfg.get("passwordauthentication") or "no").lower() == "yes"
    # the key
    if (cfg.get("pubkeyauthentication") or "yes").lower() == "no":
        out.append({"via": "ssh-key", "state": NO, "why": "pubkey_off"})
    elif uid == 0 and prl not in ("yes", "prohibit-password", "without-password"):
        out.append({"via": "ssh-key", "state": NO, "why": "root_login"})
    else:
        keys, kunknown, kwhy = usable_keys(env, user, uid, home, cfg, origin)
        keys = [k for k in keys if (k["file"], k["fp"]) not in set(after.get("keys_removed") or ())]
        if bl is not None:
            placed = []
            for k in keys:
                bad = bl.key(user, k)
                if bad:
                    kunknown = bad
                else:
                    placed.append(k)
            keys = placed
        st, why = _key_way(methods, keys, kwhy, pw_ok and pa and mark_base is None)
        if st == NO and kunknown:
            st, why = UNKNOWN, kunknown
        if st == YES and pam_state != YES:
            st, why = pam_state, ({NO: "pam_account" if pam_status != "session" else "pam_session",
                                   UNKNOWN: "pam_unknown"}.get(pam_state))
            if pam_status == "inactive":
                why = "password_inactive"
        if st == YES and pam_status == "new_authtok_reqd":
            if not pw_ok:
                st, why = NO, "password_change_no_password"
            elif mark_base:
                st, why = UNKNOWN, mark_base
        if st == YES and pam_status == "new_authtok_reqd":
            keys = [k for k in keys if not k["notty"]] if not notty_all else []
            st, why = (YES, "password_change_interactive") if keys else (NO, "password_change_no_password")
        out.append({"via": "ssh-key", "state": st, "why": why,
                    "notty": notty_all or (st == YES and all(k["notty"] for k in keys))})
    # the password
    if not pa:
        out.append({"via": "ssh-password", "state": NO, "why": "password_off"})
    elif not pw_ok:
        out.append({"via": "ssh-password", "state": NO, "why": "no_password"})
    elif uid == 0 and prl != "yes":
        out.append({"via": "ssh-password", "state": NO, "why": "root_login"})
    elif mark_base:
        out.append({"via": "ssh-password", "state": UNKNOWN, "why": mark_base})
    elif not _method_allows(methods, {"password"}):
        out.append({"via": "ssh-password", "state": NO, "why": "authmethods_unsatisfiable"})
    else:
        st = YES
        if usepam:
            ctx = _Ctx(env, user, uid, gid, shell, sh, "sshd", origin, True)
            st, _s = pam_decides(ctx, ("auth", "account", "session"))
        out.append({"via": "ssh-password", "state": st, "why": None if st == YES else ("pam_auth" if st == NO
                                                                                     else "pam_unknown"),
                    "notty": notty_all})
    # what sshd does after letting it in: no administering from there
    for w in out:
        if w["state"] != YES:
            continue
        if (cfg.get("forcecommand") or "none").strip().lower() != "none":
            w.update(state=UNKNOWN, why="sshd_forcecommand")
        elif (cfg.get("chrootdirectory") or "none").strip().lower() != "none":
            w.update(state=UNKNOWN, why="sshd_chroot")
    if dep or (not origin and cfg.get("addr_dependent")):
        for w in out:
            if w["state"] != UNKNOWN:
                w.update(state=UNKNOWN, why="depends_on_origin")
    return out


def _check(env, user, origin, since, base, mark, incidents, blocked, after) -> dict:
    pw = env.pw(user)
    if pw is None or not _NAME_RE.fullmatch(user):
        return _result(user, [], {"via": "sudo", "state": NO, "why": "no_account"})
    _name, uid, gid, home, shell = pw
    sh = shadow_entry(env, user)
    ways: list[dict] = []

    def way(via, state, why=None, **kw):
        ways.append({"via": via, "state": state, "why": why, **kw})

    if user in (after.get("locked") or ()):
        return _result(user, [], {"via": "sudo", "state": NO, "why": "account_expired"})
    if sh is None:
        return _result(user, [{"via": "ssh-key", "state": UNKNOWN, "why": "no_shadow"}],
                       {"via": "sudo", "state": UNKNOWN, "why": "no_shadow"})
    if not _shell_ok(env, shell):
        return _result(user, [{"via": "ssh-key", "state": NO, "why": "shell", "shell": shell}],
                       {"via": "sudo", "state": NO, "why": "shell"})
    exp = _int(sh[7])
    if exp is not None and exp <= _days(env):
        return _result(user, [], {"via": "sudo", "state": NO, "why": "account_expired"})
    if _nologin(env) and uid != 0:
        return _result(user, [{"via": "ssh-key", "state": NO, "why": "nologin"}],
                       {"via": "sudo", "state": NO, "why": "nologin"})
    bl = Baseline(base, since, env, incidents) if since is not None else None
    if bl is not None:
        bad = bl.account(user)
        if bad:
            return _result(user, [{"via": "ssh-key", "state": UNKNOWN, "why": bad}],
                           {"via": "sudo", "state": UNKNOWN, "why": bad})
    pw_ok = password_usable(sh)
    pw_base = None if bl is None else bl.password(user, mark)
    blocked = _blocked_origins() if blocked is None else blocked
    units_off = set(after.get("units_off") or ())
    alive = sshd_alive(env) and not (units_off & SSH_UNITS)
    if not alive:
        way("ssh-key", NO, "sshd_off")
    elif origin and origin in blocked:
        way("ssh-key", NO, "blocked_origin")
    else:
        cfgs, cwhy = sshd_configs(env, user, origin)
        if not cfgs:
            # a configuration sshd does not accept would not start again, but the sshd already running keeps what it
            # read: for the owner it is not a door, for whoever closes an intruder's it is
            way("ssh-key", UNKNOWN, cwhy)
        found = [_origin_ways(env, cfg, user, uid, gid, home, shell, sh, origin, bl, pw_base, after) for cfg in cfgs]
        for via in ("ssh-key", "ssh-password"):
            got = [w for pair in found for w in pair if w["via"] == via]
            if got:
                ways.append(max(got, key=lambda w: (_RANK[w["state"]], not w.get("notty"))))
    # the console
    con_units = [u for u in ("getty@tty1.service", "serial-getty@ttyS0.service", "serial-getty@hvc0.service",
                             "serial-getty@ttyAMA0.service")]
    con = [s for s in (_unit_state(env, u) for u in con_units) if s is not None]
    if not con or not any(a or e for a, e in con):
        way("console", NO, "console_off")
    elif alive and not _console_logins(env, user):
        way("console", NO, "console_ssh")
    elif not pw_ok:
        way("console", NO, "no_password")
    elif pw_base:
        way("console", UNKNOWN, pw_base)
    else:
        ctx = _Ctx(env, user, uid, gid, shell, sh, "login", None, True)
        st, _s = pam_decides(ctx, ("auth", "account", "session"))
        way("console", st, None if st == YES else ("pam_auth" if st == NO else "pam_unknown"))
    tty_way = any(w["state"] == YES and not w.get("notty") for w in ways)
    admin = admin_way(env, user, uid, gid, shell, sh, notty=not tty_way)
    if bl is not None and admin["state"] == YES and admin["via"] != "root":
        bad = bl.membership(user, gid) or (bl.sudo() if admin["via"] == "sudo" else None)
        if not bad and admin.get("password"):
            bad = pw_base
        if bad:
            admin = {**admin, "state": UNKNOWN, "why": bad}
    removed = {g for (u, g) in (after.get("groups_removed") or ()) if u == user}
    if removed and admin["state"] == YES and admin["via"] != "root":
        admin = {**admin, "state": UNKNOWN, "why": "not_baseline"}
    return _result(user, ways, admin, [FIREWALL_NOTE] if any(w["via"].startswith("ssh") for w in ways) else [])


def can_get_in(user: str, env: Env | None = None, origins=None) -> bool:
    """For closing an intruder's doors: can anyone get in with this account by some way («yes» or «unknown»)? With
    `origins` (where the intruder came from), asked from each of them and then from any address, as whoever holds the
    key or the password may come from another one; a doubt that depends on the origin is a way in."""
    for origin in [*list(origins or [])[:ORIGINS_MAX], None]:
        # an address Arx blocked is not a closed door: the key or the password still open from any other one
        r = check(user, origin=origin if origin and _ip(origin) is not None else None, env=env, blocked=set())
        if any(w["state"] in (YES, UNKNOWN) for w in r["ways"]) or (not r["ways"] and r["state"] != NO):
            return True
    return False


def _methods(cfg: dict) -> list[list[str]] | None:
    """AuthenticationMethods as lists of methods (any of them is enough); None for «any»."""
    raw = " ".join(cfg.get("authenticationmethods") or ["any"]).strip()
    if not raw or raw == "any":
        return None
    return [m.split(",") for m in raw.split()]


def _method_allows(methods, have: set[str]) -> bool:
    if methods is None:
        return True
    return any(all(m.split(":", 1)[0] in have for m in lst) for lst in methods)


def _key_way(methods, keys: list[dict], kwhy: str, password: bool) -> tuple[str, str | None]:
    if not keys:
        return NO, kwhy
    if methods is None:
        return YES, None
    unknown = False
    for lst in methods:
        need_keys = sum(1 for m in lst if m == "publickey")
        others = [m.split(":", 1)[0] for m in lst if m != "publickey"]
        if need_keys == 0:
            continue
        if len({k["fp"] for k in keys}) < need_keys:
            continue
        if all(o == "password" for o in others) and (not others or password):
            return YES, None
        if any(o in ("keyboard-interactive", "gssapi-with-mic", "hostbased") for o in others):
            unknown = True
    return (UNKNOWN, "authmethods_unknown") if unknown else (NO, "authmethods_unsatisfiable")


# ── the guards ───────────────────────────────────────────────────────────────
_cache_lock = threading.Lock()
_cache: dict = {}
_SIG_PATHS = ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config",
              "/etc/security/access.conf", "/etc/login.defs", "/etc/nologin", "/run/nologin", "/etc/shells",
              "/etc/doas.conf")
_SIG_DIRS = ("/etc/sudoers.d", "/etc/ssh/sshd_config.d", "/etc/pam.d", "/etc/security")


def signature(env: Env | None = None, extra=()) -> tuple:
    """What a cached answer depends on: the files, the sshd includes and the minute (expiry times)."""
    env = env or ENV
    out = [int(env.now() // 60)]
    for p in (*_SIG_PATHS, *extra):
        st = env.lstat(p)
        out.append((p, st and (st.st_ino, st.st_mtime_ns, st.st_size, st.st_mode, st.st_uid)))
    for d in _SIG_DIRS:
        for p in sorted(glob.glob(env.path(d) + "/*")):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            out.append((p, st.st_ino, st.st_mtime_ns, st.st_size))
    try:
        from arx.modules import integrity
        out += [(p, os.stat(p).st_mtime_ns) for p in integrity._sshd_conf_files() if os.path.exists(p)]
    except Exception:  # noqa: BLE001 - without the includes, the minute still bounds it
        pass
    return tuple(out)


def admins_with_door(exclude=(), origin_of=None, since: float | None = None, base: dict | None = None,
                     env: Env | None = None, fresh: bool = False, after: dict | None = None,
                     names: set | None = None, marks: dict | None = None, incidents=None) -> list[dict]:
    """The accounts that administer and can get in (only «yes»), with the result of each one checked."""
    env = env or ENV
    if names is None:
        from arx.modules import admins
        names = admins.admin_names()
    origin_of = origin_of or (lambda _u: [None])
    key = (tuple(sorted(names)), tuple(sorted(exclude)), since, repr(sorted((after or {}).items())))
    sig = None if fresh else signature(env)
    if sig is not None:
        with _cache_lock:
            hit = _cache.get(key)
            if hit and hit[0] == sig and 0 <= time.monotonic() - hit[1] < hit[3]:
                return list(hit[2])
    out = []
    for name in sorted(set(names) - set(exclude)):
        res = None
        for origin in origin_of(name) or [None]:
            r = check(name, origin=origin, since=since, base=base, env=env, after=after,
                      mark=(marks or {}).get(name), incidents=incidents)
            if res is None or (r["state"] == YES and res["state"] != YES):
                res = r
            if r["state"] == YES:
                break
        out.append(res)
    if sig is not None:
        with _cache_lock:
            keep = UNKNOWN_S if any(r["state"] == UNKNOWN for r in out) else CACHE_S
            _cache[key] = (sig, time.monotonic(), list(out), keep)
    return out


def leaves_no_admin(user: str, since: float | None = None, fresh: bool = False, after: dict | None = None,
                    env: Env | None = None) -> tuple[bool, list[dict]]:
    """Would taking `user`'s access away leave nobody who administers and can still get in? (True if it cannot be
    known.) With the checks of the others, for the reason."""
    try:
        from arx.modules import admins
        names = admins.admin_names()
    except Exception:  # noqa: BLE001
        return True, []
    if user not in names and user not in (getattr(names, "unsure", ()) or ()):   # la que no se sabe, cuenta como suya
        return False, []
    ctx = context(since)
    others = admins_with_door(exclude={user}, since=since, fresh=fresh, after=after, env=env, names=names, **ctx)
    return not any(o["state"] == YES for o in others), others


def context(since: float | None) -> dict:
    """What `check` needs from Arx itself: the baseline, the accounts' origins, their shadow marks and the incidents."""
    out: dict = {}
    try:
        from arx.modules import baseline
        b = baseline.load()
    except Exception:  # noqa: BLE001
        b = None
    out["base"] = b
    out["origin_of"] = lambda u, _b=b: _origins(u, _b)
    if since is not None:
        out["marks"] = shadow_marks()
        out["incidents"] = _incident_since
    return out


def _origins(user: str, base: dict | None) -> list[str | None]:
    items = ((base or {}).get("sets") or {}).get("login_users") or {}
    mine = [(-(items.get(i) or 0) if isinstance(items, dict) else 0, i.partition("@")[2]) for i in items
            if i.partition("@")[0] == user and _ip(i.partition("@")[2])]
    ips = [ip for _n, ip in sorted(mine)][:ORIGINS_MAX]   # where it comes from most, a few
    return ips or [None]


def _incidents_between(oracle, start: float, end: float) -> bool | None:
    """Any incident in [start, end)? `oracle(start, end)` answers it; an oracle of one argument answers «any incident
    from x on», and then the one at `end` (the incident being handled) is the last one."""
    if oracle is None:
        return None
    try:
        return oracle(start, end)
    except TypeError:
        a, b = oracle(start), oracle(end)
        if a is None or b is None:
            return None
        return bool(a) and not bool(b)


def _incident_since(at: float, until: float | None = None) -> bool | None:
    """Any high or critical finding in [at, until)? None if it cannot be read."""
    try:
        from arx.modules.response import findings_store
        st = findings_store.load_findings()
    except Exception:  # noqa: BLE001
        return None
    for f in (st or {}).values():
        if not isinstance(f, dict) or f.get("sev") not in ("high", "crit"):
            continue
        first = f.get("first_seen") or f.get("at")
        try:
            t = float(first) if not isinstance(first, str) else time.mktime(time.strptime(first[:19],
                                                                                         "%Y-%m-%dT%H:%M:%S"))
        except (TypeError, ValueError):
            return None
        if t >= at and (until is None or t < until):
            return True
    return False


# ── shadow marks: the password field without keeping it ─────────────────────
MARK_CONTEXT = b"arx doors shadow mark v1"


def mark_of(key: bytes, user: str, field: str) -> str:
    return hmac.new(key, MARK_CONTEXT + b"\0" + user.encode() + b"\0" + field.encode(), hashlib.sha256).hexdigest()


def compute_marks(key: bytes, env: Env | None = None) -> dict[str, str]:
    env = env or ENV
    out = {}
    for line in textlines(env.read("/etc/shadow") or ""):
        f = line.split(":")
        if len(f) >= 2 and f[0] and _NAME_RE.fullmatch(f[0]):
            out[f[0]] = mark_of(key, f[0], f[1])
    return out


def _local_key() -> bytes | None:
    try:
        from arx import tpmseal
        k, _kind = tpmseal._state_key("doors", create=True)
        if k:
            tpmseal.state_key_commit("doors")
        return k
    except Exception:  # noqa: BLE001
        return None


def shadow_marks() -> dict[str, str]:
    """The current marks of every account, «gate:…» from the gate (its own key, which root outside it cannot use)
    when it answers, else «local:…» with Arx's own key. {} if neither can make them."""
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "shadow_marks"}, limit=1 << 18)
        if isinstance(r, dict) and r.get("ok") and isinstance(r.get("marks"), dict):
            return {str(k): "gate:" + str(v) for k, v in r["marks"].items()}
    except Exception:  # noqa: BLE001 - without the gate, Arx's key
        pass
    return _local_marks()


def _local_marks() -> dict[str, str]:
    k = _local_key()
    return {u: "local:" + m for u, m in compute_marks(k).items()} if k else {}


def group_lines(env: Env | None = None) -> dict[str, str]:
    """{group: its line of /etc/group, normalized} (what is sealed for «its group was there before»)."""
    env = env or ENV
    out = {}
    for line in textlines(env.read("/etc/group") or ""):
        f = line.strip().split(":")
        if len(f) >= 4 and f[0] and not f[0].startswith("#"):
            out[f[0]] = ":".join([f[0], f[2], ",".join(sorted(m for m in f[3].split(",") if m))])
    return out


SEALS = ("shadow_marks", "group_seal")


def refresh_seals(b: dict, field: str, items: dict[str, str], now: float | None = None,
                  learning: bool = False) -> bool:
    """Keeps a seal of the baseline («shadow_marks», «group_seal») in step: a new or changed item is sealed with its
    date, as a first seal unless the baseline is still being learned. A mark Arx made with its own key never replaces
    one the gate made (the gate did not answer this time); the gate's replaces Arx's keeping its date when the
    password is still the one Arx had marked. True if something changed."""
    now = time.time() if now is None else now
    cur = b.setdefault(field, {})
    changed = False
    gate_now = any(str(v).startswith("gate:") for v in items.values())
    mine = None
    for name, m in items.items():
        old = cur.get(name)
        if isinstance(old, dict) and old.get("m") == m:
            continue
        if isinstance(old, dict) and str(old.get("m") or "").startswith("gate:") and str(m).startswith("local:"):
            continue
        if field == "shadow_marks" and isinstance(old, dict) and str(old.get("m") or "").startswith("local:") and \
                str(m).startswith("gate:"):
            mine = _local_marks() if mine is None else mine
            if mine.get(name) == old["m"]:
                cur[name] = {**old, "m": m}      # la misma contraseña, ahora con la marca del gate: su fecha no cambia
                changed = True
                continue
        cur[name] = {"m": m, "at": now, **({} if learning else {"adopted": True})}
        changed = True
    for name in [n for n, old in cur.items() if n not in items and not (field == "shadow_marks" and not gate_now
                                                                         and str((old or {}).get("m") or "")
                                                                         .startswith("gate:"))]:
        cur.pop(name, None)
        changed = True
    return changed


def accept_seal(b: dict, field: str, name: str, items: dict[str, str], now: float | None = None) -> bool:
    """A person accepted it as it is now (`arx accept`): no longer a first seal."""
    m = items.get(name)
    if not m:
        return False
    b.setdefault(field, {})[name] = {"m": m, "at": time.time() if now is None else now}
    return True


def seal_signature(env: Env | None = None) -> tuple:
    env = env or ENV
    return tuple((p, st and (st.st_ino, st.st_mtime_ns, st.st_size)) for p in ("/etc/shadow", "/etc/group")
                 for st in [env.lstat(p)])


# ── for the alert when a lock is not done ────────────────────────────────────
def explain(others: list[dict]) -> list[str]:
    """One line per account: who stays as a door, and why each of the others does not count."""
    lines = []
    for r in others:
        if r["state"] == YES:
            via = next((w["via"] for w in r["ways"] if w["state"] == YES), "?")
            lines.append(tr("{user}: can still get in ({via}) and administer", user=r["user"], via=via))
            continue
        why = r["admin"].get("why") if r["admin"]["state"] != YES else None
        if why is None:
            w = next((w for w in r["ways"] if w.get("why")), None)
            why = w.get("why") if w else "not_admin"
            text = why_text(why, shell=(w or {}).get("shell", ""), error=(w or {}).get("error", ""))
        else:
            text = why_text(why, shell="", error="")
        lines.append(tr("{user}: does not count ({why})", user=r["user"], why=text))
    return lines
