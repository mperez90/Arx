"""doors: who can still get in and administer (rc4 «puertas»).

Every case was measured against a real sshd and sudo (Debian 13, OpenSSH 10.0p2, sudo 1.9.16): the table says what
sshd did and what doors has to say. The PAM stacks of the matrix are the ones of clean installs (Debian 12 and 13,
Ubuntu 22.04 and 24.04, Rocky 9, Alma 10, Fedora), where a normal administrator with a key gets in.
"""
import os
os.environ["ARX_LANG"] = "es"

import base64
import contextlib
import io
import json
import shutil
import struct
import tempfile
import unittest
from unittest import mock
from pathlib import Path
import sys  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx.modules import doors  # noqa: E402
from arx.modules import fsworker  # noqa: E402

_INPROC = mock.patch.object(fsworker, "INPROC", True)


def setUpModule():
    """What doors reads of the account goes through a process apart with a deadline of real seconds. Here the question is what
    doors says of what it read, so it is read in this same process: how busy the machine is changes nothing."""
    _INPROC.start()


def tearDownModule():
    _INPROC.stop()


FIX = Path(__file__).parent / "fixtures" / "doors"
NOW = 1_800_000_000.0
DAY = int(NOW // 86400)
UID = os.getuid() if os.getuid() != 0 else 1001
PW = "$y$j9T$abcdefghijklmnop$0123456789abcdefghijklmnopqrstuvwxyzABCDE"


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _ed25519(seed: int = 1) -> str:
    return "ssh-ed25519 " + base64.b64encode(_s(b"ssh-ed25519") + _s(bytes([seed]) * 32)).decode()


def _rsa(bits: int = 2048) -> str:
    n = (1 << (bits - 1)) | 0x10001
    nb = n.to_bytes(bits // 8, "big")
    return "ssh-rsa " + base64.b64encode(_s(b"ssh-rsa") + _s(b"\x01\x00\x01") + _s(b"\x00" + nb)).decode()


def _manifest():
    return json.loads((FIX / "manifest.json").read_text(encoding="utf-8"))


def _put(root: Path, rel: str, data: str, mode: int = 0o644):
    p = root / rel.lstrip("/")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data, encoding="utf-8", newline="\n")
    os.chmod(p, mode)
    return p


class Box:
    """A small server in a folder: its files from one system of the matrix, plus the commands doors runs."""

    def __init__(self, system: str = "debian-13", user: str = "dt", uid: int = UID):
        self.tmp = Path(tempfile.mkdtemp(prefix="doors-"))
        self.system, self.user, self.uid = system, user, uid
        m = _manifest()[system]
        for rel, h in m.items():
            if rel.startswith("etc/"):
                _put(self.tmp, rel, (FIX / "files" / h).read_text(encoding="utf-8"))
        self.sshd_T = doors.parse_sshd_T((FIX / "files" / m["sshd-T.txt"]).read_text(encoding="utf-8"))
        self.modules = {ln.strip() for ln in (FIX / "files" / m["pam-modules.txt"]).read_text(encoding="utf-8")
                        .split("\n") if ln.strip()}
        self.sshd = {"usepam": "yes", "passwordauthentication": "no", "kbdinteractiveauthentication": "no",
                     "pubkeyauthentication": "yes", "strictmodes": "yes", "permitrootlogin": "without-password",
                     "authorizedkeysfile": [".ssh/authorized_keys"], "listenaddress": ["0.0.0.0:22"],
                     "authenticationmethods": ["any"]}
        self.match: dict = {}
        self.sshd_fails = False
        self.debian = system.startswith(("debian", "ubuntu"))
        self.sudo_defaults: list[str] = []
        self.sudo_nopasswd = False
        self.sudo_grant = True
        self.revoked_krl = False
        self.ssh_keygen = True
        self.units_active = {"ssh.service", "getty@tty1.service"}
        self.console_login = False
        self.stats: dict = {}
        self.home = "/root" if user == "root" else f"/home/{user}"
        self.gid = 0 if user == "root" else 1001
        self.shell = "/bin/bash"
        self.passwd = [("root", 0, 0, "/root", "/bin/bash")]
        if user != "root":
            self.passwd.append((user, uid, self.gid, self.home, self.shell))
        admin_group = "sudo" if self.debian else "wheel"
        self.groups = [("root", 0, []), (admin_group, 27, [user] if user != "root" else []), (user, 1001, [])]
        self.shadow = {"root": ["root", PW, str(DAY - 10), "0", "99999", "7", "", "", ""],
                       user: [user, PW, str(DAY - 10), "0", "99999", "7", "", "", ""]}
        self.keys = [_ed25519()]
        self.key_mode, self.home_mode, self.ssh_mode = 0o600, 0o750, 0o700
        _put(self.tmp, "etc/os-release", 'ID=debian\n' if self.debian else 'ID="rocky"\nID_LIKE="rhel centos fedora"\n')
        _put(self.tmp, "usr/sbin/sshd", "", 0o755)

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def runner(self, argv):
        if argv[0].endswith("sshd") and argv[1:2] == ["-t"]:
            return (255, "", "Disabled method \"password\" in AuthenticationMethods list") if self.sshd_fails \
                else (0, "", "")
        if argv[0].endswith("sshd") and argv[1:2] == ["-T"]:
            if self.sshd_fails:
                return 255, "", "Disabled method \"password\" in AuthenticationMethods list"
            addr = dict(kv.split("=", 1) for kv in argv[3].split(",")).get("addr")
            eff = {**self.sshd_T, **self.sshd, **self.match.get(addr, {})}
            out = []
            for k, v in eff.items():
                for item in (v if isinstance(v, list) else [v]):
                    out.append(f"{k} {item}")
            return 0, "\n".join(out) + "\n", ""
        if argv[0].endswith("sshd") and argv[1:2] == ["-V"]:
            return 0, "", "OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5" if self.debian else "OpenSSH_9.9p1, OpenSSL 3"
        if argv[0] == "systemctl":
            on = argv[2] in self.units_active
            if argv[1] == "is-active":
                return (0, "active\n", "") if on else (3, "inactive\n", "")
            return (0, "enabled\n", "") if on else (1, "disabled\n", "")
        if argv[0] == "sudo":
            name = argv[-1]
            head = "Matching Defaults entries for {u} on h:\n    env_reset, mail_badpass, use_pty{x}\n\n".format(
                u=name, x="".join(", " + d for d in self.sudo_defaults))
            if not self.sudo_grant or name == "root":
                return 1, head + f"User {name} is not allowed to run sudo on h.\n", ""
            grant = "(ALL) NOPASSWD: ALL" if self.sudo_nopasswd else "(ALL : ALL) ALL"
            return 0, head + f"User {name} may run the following commands on h:\n    {grant}\n", ""
        if argv[0] == "ssh-keygen":
            if not self.ssh_keygen:
                return None
            return (1, f"{argv[-1]} (REVOKED)\n", "") if self.revoked_krl else (0, f"{argv[-1]} (ok)\n", "")
        if argv[0] == "last":
            return 0, (f"{self.user}  tty1  Mon Jan 11 10:00:00 2027\n" if self.console_login else ""), ""
        if argv[0] == "journalctl":
            return 0, "", ""
        return None

    def env(self):
        _put(self.tmp, "etc/passwd", "".join(f"{n}:x:{u}:{g}::{h}:{s}\n" for n, u, g, h, s in self.passwd))
        _put(self.tmp, "etc/group", "".join(f"{n}:x:{g}:{','.join(m)}\n" for n, g, m in self.groups))
        _put(self.tmp, "etc/shadow", "".join(":".join(f) + "\n" for f in self.shadow.values()), 0o600)
        if self.keys is not None:
            ak = self.home + "/.ssh/authorized_keys"
            _put(self.tmp, ak, "".join(k + "\n" for k in self.keys), self.key_mode)
            os.chmod(self.tmp / (self.home.lstrip("/") + "/.ssh"), self.ssh_mode)
            os.chmod(self.tmp / self.home.lstrip("/"), self.home_mode)
        if self.user == "root":
            for p in ("/root", "/root/.ssh", "/root/.ssh/authorized_keys", "/"):
                self.stats.setdefault(p, (0o700 if p != "/" else 0o755, 0, 0))
        else:                                    # el dueño y el grupo son los de la cuenta, sea cual sea el equipo
            mine = self.passwd[1][1], self.gid
            for p, mode in ((self.home, self.home_mode), (self.home + "/.ssh", self.ssh_mode),
                            (self.home + "/.ssh/authorized_keys", self.key_mode)):
                if self.stats.get(p, (0, *mine))[1:] == mine:
                    self.stats[p] = (mode, *mine)
        return doors.Env(root=str(self.tmp), runner=self.runner, now=NOW, modules=self.modules,
                         passwd=self.passwd, groups=self.groups, stats=self.stats)

    def check(self, origin="127.0.0.1", **kw):
        return doors.check(self.user, origin=origin, env=self.env(), blocked=set(), **kw)


def apply(box: Box, change: dict) -> None:
    u = box.user
    sh = box.shadow[u]
    for k, v in change.items():
        if k == "shell":
            box.passwd = [(n, i, g, h, v if n == u else s) for n, i, g, h, s in box.passwd]
        elif k == "pw" and v == "!locked":
            sh[1] = "!" + PW
        elif k == "expire_days_ago":
            sh[7] = str(DAY - v)
        elif k == "lastchg":
            sh[2] = str(v)
        elif k == "aging":
            sh[2], sh[4] = str(DAY - 100), "1"
            sh[6] = "1" if v == "expired_past_inactive" else ""
        elif k == "nologin":
            _put(box.tmp, "etc/nologin", "maintenance\n")
        elif k == "sshd":
            for kk, vv in v.items():
                box.sshd[kk] = [x for x in vv.split()] if kk in doors._MULTI and kk != "authenticationmethods" \
                    else ([vv] if kk == "authenticationmethods" else vv)
        elif k == "sshd_t_fails":
            box.sshd_fails = True
        elif k == "sshd_match_addr":
            box.match = v
        elif k == "sshd_include":
            box.sshd.update({kk: vv.split() for kk, vv in v.items()})
        elif k == "mode":
            box.key_mode = v.get("authorized_keys", box.key_mode)
            box.home_mode = v.get("home", box.home_mode)
            box.ssh_mode = v.get("ssh_dir", box.ssh_mode)
        elif k in ("home_group", "ssh_dir_group"):
            gid = next(g for n, g, _m in box.groups if n == v) if any(n == v for n, _g, _m in box.groups) else 50
            if not any(n == v for n, _g, _m in box.groups):
                box.groups.append((v, gid, []))
            path = box.home if k == "home_group" else box.home + "/.ssh"
            mode = box.home_mode if k == "home_group" else box.ssh_mode
            box.stats[path] = ("later", UID, gid)
        elif k == "group_members":
            box.groups = [(n, g, v.get(n, m)) for n, g, m in box.groups]
        elif k == "primary_of":
            for grp_name, users in v.items():
                gid = next(g for n, g, _m in box.groups if n == grp_name)
                for other in users:
                    box.passwd.append((other, 2000, gid, f"/home/{other}", "/bin/bash"))
        elif k == "sshd_family":
            box.debian = False
        elif k == "owner":
            for what, who in v.items():
                path = {"ssh_dir": box.home + "/.ssh", "authorized_keys": box.home + "/.ssh/authorized_keys"}[what]
                box.stats[path] = ("later", 0 if who == "root" else 65534, 0 if who == "root" else 65534)
        elif k == "keys_at":
            _put(box.tmp, v, box.keys[0] + "\n", 0o644)
            box.stats[v] = (0o644, 0, 0)
            for d in ("/etc/ssh/dtkeys", "/etc/ssh", "/etc", "/"):
                box.stats[d] = (0o755, 0, 0)
            box.keys = None
        elif k == "key_opts":
            box.keys = [f"{v} {box.keys[0]}"]
        elif k == "key":
            box.keys = [_rsa(2048)]
        elif k == "revoked":
            if v == "krl":
                _put(box.tmp, "etc/ssh/dt.krl", "SSHKRL\n\0binary")
                box.sshd["revokedkeys"] = "/etc/ssh/dt.krl"
                box.revoked_krl = True
            else:
                _put(box.tmp, "etc/ssh/dt.revoked", box.keys[0] + "\n")
                box.sshd["revokedkeys"] = "/etc/ssh/dt.revoked"
        elif k == "no_ssh_keygen":
            box.ssh_keygen = False
            box.revoked_krl = False
        elif k == "pam_first":
            lines = v if isinstance(v, list) else [v]
            p = box.tmp / "etc/pam.d/sshd"
            p.write_text("\n".join(lines) + "\n" + p.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        elif k == "access_conf":
            _put(box.tmp, "etc/security/access.conf", "\n".join(v) + "\n")
        elif k == "sudo_defaults":
            box.sudo_defaults = list(v)
        elif k == "sudo_nopasswd":
            box.sudo_nopasswd = True
    # owners and modes set «later»: the mode of the moment
    for p, (mode, uid, gid) in list(box.stats.items()):
        if mode == "later":
            m = box.key_mode if p.endswith("authorized_keys") else (box.ssh_mode if p.endswith(".ssh") else box.home_mode)
            box.stats[p] = (m, uid, gid)


# id, change, what sshd did, ssh, admin, door, why (measured; see the module text). «unknown»: it is a door for
# whoever closes an intruder's ways in (a forced command, a certificate authority), never one that keeps the owner in
CASES = [
    ("c01", {}, "ENTRA", "yes", "yes", "yes", None),
    ("c02", {"shell": "/usr/sbin/nologin"}, "NO", "no", "no", "no", "shell"),
    ("c03", {"shell": "/bin/false"}, "NO", "no", "no", "no", "shell"),
    ("c04", {"sshd": {"usepam": "no"}, "pw": "!locked"}, "NO", "no", "no", "no", "usepam_no_locked"),
    ("c05", {"pw": "!locked"}, "ENTRA", "yes", "no", "no", "sudo_needs_password"),
    ("c06", {"expire_days_ago": 1}, "NO", "no", "no", "no", "account_expired"),
    ("c07", {"expire_days_ago": 1, "sshd": {"usepam": "no"}}, "NO", "no", "no", "no", "account_expired"),
    ("c08", {"lastchg": 0}, "NO sin TTY", "yes", "yes", "yes", "password_change_interactive"),
    ("c08x", {"lastchg": 0, "pw": "!locked"}, "(deducido)", "no", "no", "no", "password_change_no_password"),
    ("c09", {"aging": "expired_past_inactive"}, "NO", "no", None, "no", "password_inactive"),
    ("c09b", {"aging": "expired_no_inactive"}, "NO sin TTY", "yes", "yes", "yes", "password_change_interactive"),
    ("c09c", {"aging": "expired_past_inactive", "sshd": {"usepam": "no"}}, "ENTRA", "yes", None, "-", None),
    ("c10", {"nologin": True}, "NO", "no", "no", "no", "nologin"),
    ("c11", {"sshd": {"denyusers": "dt"}}, "NO", "no", "yes", "no", "sshd_denyusers"),
    ("c12", {"sshd": {"allowusers": "otro"}}, "NO", "no", "yes", "no", "sshd_allowusers"),
    ("c13", {"sshd": {"allowusers": "dt@192.0.2.0/24"}}, "NO", "no", "yes", "no", "sshd_allowusers"),
    ("c13b", {"sshd": {"allowusers": "dt@127.0.0.1"}}, "ENTRA", "yes", "yes", "yes", None),
    ("c14", {"sshd": {"allowgroups": "sudo"}}, "ENTRA", "yes", "yes", "yes", None),
    ("c14b", {"sshd": {"denygroups": "sudo"}}, "NO", "no", "yes", "no", "sshd_denygroups"),
    ("c15", {"sshd_t_fails": True}, "no arranca", "unknown", "yes", "unknown", "sshd_config_invalid"),
    ("c15b", {"sshd": {"passwordauthentication": "yes", "authenticationmethods": "publickey,password"}},
     "pide contraseña", "yes", "yes", "yes", None),
    ("c15c", {"sshd": {"passwordauthentication": "yes", "authenticationmethods": "publickey,password"},
              "pw": "!locked"}, "NO", "no", "no", "no", "authmethods_unsatisfiable"),
    ("c16", {"sshd": {"authenticationmethods": "publickey,publickey"}}, "NO", "no", "yes", "no",
     "authmethods_unsatisfiable"),
    ("c17", {"sshd": {"authenticationmethods": "publickey password"}}, "ENTRA", "yes", "yes", "yes", None),
    ("c18", {"sshd": {"pubkeyauthentication": "no"}}, "NO", "no", "yes", "no", "pubkey_off"),
    ("c19", {"mode": {"authorized_keys": 0o666}}, "NO", "no", "yes", "no", "strictmodes"),
    ("c20", {"mode": {"authorized_keys": 0o666}, "sshd": {"strictmodes": "no"}}, "ENTRA", "yes", "yes", "yes", None),
    ("c21", {"mode": {"home": 0o777}}, "NO", "no", "yes", "no", "strictmodes"),
    ("c21b", {"mode": {"home": 0o775}}, "ENTRA", "yes", "yes", "yes", None),
    ("c21c", {"mode": {"home": 0o775}, "home_group": "sudo"}, "ENTRA", "yes", "yes", "yes", None),
    ("c21c2", {"mode": {"home": 0o775}, "home_group": "sudo", "group_members": {"sudo": ["dt", "ana"]}},
     "(regla)", "no", "yes", "no", "strictmodes"),
    ("c21c3", {"mode": {"home": 0o775}, "home_group": "staff", "primary_of": {"staff": ["ana"]}}, "(regla)",
     "no", "yes", "no", "strictmodes"),
    ("c21d", {"mode": {"ssh_dir": 0o770}, "ssh_dir_group": "sudo"}, "ENTRA", "yes", "yes", "yes", None),
    ("c21e", {"mode": {"authorized_keys": 0o660}}, "ENTRA", "yes", "yes", "yes", None),
    ("c21r", {"mode": {"home": 0o775}, "sshd_family": "upstream"}, "(sin medir)", "no", "yes", "no",
     "strictmodes_unmeasured"),
    ("c22", {"owner": {"ssh_dir": "nobody"}}, "NO", "no", "yes", "no", "strictmodes"),
    ("c23", {"owner": {"authorized_keys": "root"}, "mode": {"authorized_keys": 0o644}}, "ENTRA", "yes", "yes", "yes",
     None),
    ("c23b", {"owner": {"authorized_keys": "nobody"}}, "NO", "no", "yes", "no", "strictmodes"),
    ("c24", {"sshd": {"authorizedkeysfile": "/etc/ssh/dtkeys/%u"}, "keys_at": "/etc/ssh/dtkeys/dt"}, "ENTRA", "yes",
     "yes", "yes", None),
    ("c25", {"key_opts": 'command="echo FORZADA"'}, "NO", "unknown", "yes", "no", "key_forced_command"),
    ("c26", {"key_opts": "restrict"}, "ENTRA", "yes", "yes", "yes", None),
    ("c26b", {"key_opts": "restrict", "sudo_defaults": ["requiretty"]}, "ENTRA; sudo sin tty", "yes", "no", "no",
     "sudo_requiretty"),
    ("c27", {"key_opts": "no-pty"}, "ENTRA", "yes", "yes", "yes", None),
    ("c27b", {"key_opts": "no-pty", "sudo_defaults": ["requiretty"], "sudo_nopasswd": True}, "(regla)", "yes", "no",
     "no", "sudo_requiretty"),
    ("c28", {"key_opts": 'expiry-time="20200101"'}, "NO", "no", "yes", "no", "key_expired"),
    ("c29", {"key_opts": 'expiry-time="20991231"'}, "ENTRA", "yes", "yes", "yes", None),
    ("c30", {"key_opts": 'from="192.0.2.1"'}, "NO", "no", "yes", "no", "key_from"),
    ("c31", {"key_opts": 'from="127.0.0.1"'}, "ENTRA", "yes", "yes", "yes", None),
    ("c32", {"key_opts": 'from="127.0.0.0/8"'}, "ENTRA", "yes", "yes", "yes", None),
    ("c32b", {"key_opts": 'from="localhost"'}, "NO", "no", "yes", "no", "key_from"),
    ("c33", {"sshd": {"pubkeyacceptedalgorithms": "rsa-sha2-512,rsa-sha2-256"}}, "NO", "no", "yes", "no", "key_type"),
    ("c34", {"key": "rsa2048", "sshd": {"requiredrsasize": "3072"}}, "NO", "no", "yes", "no", "key_rsa_size"),
    ("c34b", {"key": "rsa2048", "sshd": {"requiredrsasize": "1024"}}, "ENTRA", "yes", "yes", "yes", None),
    ("c35", {"revoked": "krl"}, "NO", "no", "yes", "no", "key_revoked"),
    ("c35x", {"revoked": "krl", "no_ssh_keygen": True}, "(regla)", "unknown", "yes", "no", "key_revoked_unknown"),
    ("c36", {"revoked": "plain"}, "NO", "no", "yes", "no", "key_revoked"),
    ("c37", {"key_opts": "cert-authority"}, "NO", "unknown", "yes", "no", "key_cert_authority"),
    ("c39", {"pam_first": "account required pam_access.so", "access_conf": ["-:dt:ALL"]}, "NO", "no", "yes", "no",
     "pam_account"),
    ("c40", {"pam_first": "account required pam_access.so",
             "access_conf": ["+:dt:127.0.0.1", "-:ALL EXCEPT root:ALL"]}, "ENTRA", "yes", "yes", "yes", None),
    ("c41", {"sshd_match_addr": {"127.0.0.1": {"pubkeyauthentication": "no"}}}, "NO", "no", "yes", "no", "pubkey_off"),
    ("c44", {"sshd_include": {"denyusers": "dt"}}, "NO", "no", "yes", "no", "sshd_denyusers"),
    ("c45", {"pam_first": "account required pam_nonexistent_dt.so"}, "NO", "no", "yes", "no", "pam_account"),
    ("c46", {"pam_first": "-account required pam_nonexistent_dt.so"}, "NO", "no", "yes", "no", "pam_account"),
    ("c46b", {"pam_first": "-account sufficient pam_nonexistent_dt.so"}, "ENTRA", "yes", "yes", "yes", None),
    ("c46c", {"pam_first": "-account optional pam_nonexistent_dt.so"}, "ENTRA", "yes", "yes", "yes", None),
    ("c46d", {"pam_first": "-account [success=ok default=ignore] pam_nonexistent_dt.so"}, "ENTRA", "yes", "yes",
     "yes", None),
    ("c46e", {"pam_first": "-session required pam_nonexistent_dt.so"}, "NO", "no", "yes", "no", "pam_session"),
    ("c46f", {"pam_first": "session required pam_nonexistent_dt.so"}, "NO", "no", "yes", "no", "pam_session"),
    ("c47", {"pam_first": "account requisite pam_deny.so"}, "NO", "no", "yes", "no", "pam_account"),
    ("c48", {"pam_first": ["account [success=1 default=ignore] pam_succeed_if.so user = dt",
                           "account requisite pam_deny.so"]}, "ENTRA", "yes", "yes", "yes", None),
    ("c49", {"pam_first": ["account sufficient pam_permit.so", "account requisite pam_deny.so"]}, "ENTRA", "yes",
     "yes", "yes", None),
    ("c50", {"pam_first": ["account required pam_deny.so", "account sufficient pam_permit.so"]}, "NO", "no", "yes",
     "no", "pam_account"),
    ("s02", {"sudo_defaults": ["rootpw"]}, "su contraseña falla", "yes", "unknown", "no", "sudo_other_password"),
    ("s03", {"sudo_defaults": ["targetpw"]}, "su contraseña falla", "yes", "unknown", "no", "sudo_other_password"),
    ("s04", {"sudo_defaults": ["runaspw"]}, "su contraseña falla", "yes", "unknown", "no", "sudo_other_password"),
    ("s05", {"sudo_nopasswd": True, "pw": "!locked"}, "sin contraseña", "yes", "yes", "yes", None),
    ("s06", {"sudo_defaults": ["!authenticate"], "pw": "!locked"}, "sin contraseña", "yes", "yes", "yes", None),
    ("s07", {"pw": "!locked"}, "falla", "yes", "no", "no", "sudo_needs_password"),
]
ROOT_CASES = [
    ("c51", {"sshd": {"permitrootlogin": "prohibit-password"}}, "ENTRA", "yes", "yes", "yes", None),
    ("c52", {"sshd": {"permitrootlogin": "forced-commands-only"}}, "NO", "no", "yes", "no", "root_login"),
    ("c53", {"sshd": {"permitrootlogin": "no"}}, "NO", "no", "yes", "no", "root_login"),
    ("c54", {"nologin": True}, "ENTRA", "yes", "yes", "yes", None),
]


def _ssh(r):
    states = [w["state"] for w in r["ways"] if w["via"].startswith("ssh")]
    return "yes" if "yes" in states else ("unknown" if "unknown" in states else "no")


def _whys(r):
    return {w.get("why") for w in r["ways"]} | {r["admin"].get("why")}


class Measured(unittest.TestCase):
    """What sshd and sudo really did, case by case."""

    def _run(self, cases, user):
        for cid, change, _sshd, ssh, admin, door, why in cases:
            with self.subTest(cid):
                box = Box(user=user)
                try:
                    apply(box, change)
                    r = box.check()
                finally:
                    box.close()
                self.assertEqual(_ssh(r), ssh, (cid, r))
                if admin is not None:
                    self.assertEqual(r["admin"]["state"], admin, (cid, r["admin"]))
                if door in ("yes", "no"):
                    self.assertEqual(r["state"] == "yes", door == "yes", (cid, r))
                if why is not None:
                    self.assertIn(why, _whys(r), (cid, r))

    def test_accounts(self):
        self._run(CASES, "dt")

    def test_root(self):
        self._run(ROOT_CASES, "root")

    def test_the_answers_do_not_depend_on_the_clock(self):
        with mock.patch.object(doors, "USER_IO_S", 0.0), mock.patch.dict(os.environ, {"ARX_FSWORKER": "1"}):
            self._run(CASES[:3], "dt")


class Matrix(unittest.TestCase):
    """A normal administrator with a key gets in on every clean install of the matrix."""

    def test_admin_with_key(self):
        for system in sorted(_manifest()):
            with self.subTest(system):
                box = Box(system=system)
                box.sshd = {}   # the sshd of that system, as it comes
                try:
                    r = box.check(origin="198.51.100.7")
                finally:
                    box.close()
                self.assertEqual(r["state"], "yes", (system, r))
                self.assertEqual(_ssh(r), "yes", system)


def _sealed_base(box: Box, at: float, adopted: bool = False, marks: dict | None = None, extra_files=None):
    """A baseline that sealed the account, its key, its groups, its password mark and sudoers at `at`."""
    from arx.modules import cfgsem
    env = box.env()
    files = {}
    for path, group in (("/etc/passwd", "passwd"), (box.home + "/.ssh/authorized_keys", "authorized_keys_users"),
                        ("/etc/sudoers", "sudoers")):
        text = env.read(path) or ""
        if path == "/etc/sudoers" and not text:
            _put(box.tmp, "etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n", 0o440)
            text = env.read(path)
        p = cfgsem.analyze(group, text)
        files[path] = {"g": group, "at": at, "ok": True, "canon": [list(c) if isinstance(c, tuple) else c
                                                                 for c in p.canon]}
    files.update(extra_files or {})
    seal = {"m": None, "at": at, **({"adopted": True} if adopted else {})}
    groups = {g: {**seal, "m": line} for g, line in doors.group_lines(env).items()}
    return {"meta": {"sealed": True}, "integrity_files": files, "group_seal": groups,
            "shadow_marks": {u: {**seal, "m": m} for u, m in (marks or {}).items()}}


class BeforeTheIncident(unittest.TestCase):
    """A door the intruder opened is not a door: only what the accepted baseline had before the incident counts."""

    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.close)

    def test_sealed_before_and_unchanged_counts(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={"dt": "gate:m1"})
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertEqual(r["state"], "yes", r)

    def test_a_key_added_after_the_start_does_not_count(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={"dt": "gate:m1"})
        self.box.keys = [_ed25519(2)]   # another key now: the intruder's
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertNotEqual(r["state"], "yes")
        self.assertIn("not_baseline", _whys(r))

    def test_sealed_after_the_start_does_not_count(self):
        base = _sealed_base(self.box, NOW - 60, marks={"dt": "gate:m1"})
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertNotEqual(r["state"], "yes")

    def test_a_group_joined_after_the_seal_does_not_count(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={"dt": "gate:m1"})
        self.box.groups.append(("docker", 999, ["dt"]))
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertEqual(r["admin"]["state"], "unknown", r["admin"])
        self.assertEqual(r["admin"]["why"], "not_baseline")

    def test_a_changed_password_does_not_count_for_sudo(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={"dt": "gate:m1"})
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m2", incidents=lambda at, until: False)
        self.assertEqual(r["admin"]["state"], "unknown")

    def test_a_password_sudo_does_not_need_the_mark(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={})
        self.box.sudo_nopasswd = True
        r = self.box.check(since=NOW - 3600, base=base, mark=None, incidents=lambda at, until: False)
        self.assertEqual(r["state"], "yes", r)

    def test_a_changed_sudoers_does_not_count(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={"dt": "gate:m1"})
        _put(self.box.tmp, "etc/sudoers.d/intruder", "dt ALL=(ALL) NOPASSWD: ALL\n", 0o440)
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertEqual(r["admin"]["state"], "unknown")

    def test_a_first_seal_counts_after_a_week_without_incidents(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, adopted=True, marks={"dt": "gate:m1"})
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertEqual(r["state"], "yes", r)
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: True)
        self.assertNotEqual(r["state"], "yes")
        self.assertIn("first_seal", _whys(r))
        young = _sealed_base(self.box, NOW - 2 * 86400, adopted=True, marks={"dt": "gate:m1"})
        r = self.box.check(since=NOW - 3600, base=young, mark="gate:m1", incidents=lambda at, until: False)
        self.assertNotEqual(r["state"], "yes")

    def test_without_a_baseline_nothing_counts(self):
        r = self.box.check(since=NOW - 3600, base=None, mark="gate:m1", incidents=lambda at, until: False)
        self.assertNotEqual(r["state"], "yes")


class Seals(unittest.TestCase):
    def test_learning_seals_without_first_seal_and_later_changes_are_first_seals(self):
        b: dict = {}
        self.assertTrue(doors.refresh_seals(b, "shadow_marks", {"ana": "gate:1"}, now=10, learning=True))
        self.assertNotIn("adopted", b["shadow_marks"]["ana"])
        self.assertFalse(doors.refresh_seals(b, "shadow_marks", {"ana": "gate:1"}, now=20))
        self.assertTrue(doors.refresh_seals(b, "shadow_marks", {"ana": "gate:2"}, now=30))
        self.assertEqual(b["shadow_marks"]["ana"], {"m": "gate:2", "at": 30, "adopted": True})
        self.assertTrue(doors.accept_seal(b, "shadow_marks", "ana", {"ana": "gate:2"}, now=40))
        self.assertEqual(b["shadow_marks"]["ana"], {"m": "gate:2", "at": 40})

    def test_a_local_mark_never_replaces_the_gates(self):
        b = {"shadow_marks": {"ana": {"m": "gate:1", "at": 1}}}
        self.assertFalse(doors.refresh_seals(b, "shadow_marks", {"ana": "local:9"}, now=5))
        self.assertEqual(b["shadow_marks"]["ana"]["m"], "gate:1")
        self.assertTrue(doors.refresh_seals(b, "shadow_marks", {"ana": "gate:3"}, now=6))

    def test_the_gates_mark_of_the_same_password_keeps_its_date(self):
        b = {"shadow_marks": {"ana": {"m": "local:9", "at": 1}, "leo": {"m": "local:7", "at": 2, "adopted": True},
                              "eva": {"m": "local:5", "at": 3}}}
        with mock.patch.object(doors, "_local_marks", lambda: {"ana": "local:9", "leo": "local:7", "eva": "local:6"}):
            self.assertTrue(doors.refresh_seals(b, "shadow_marks", {"ana": "gate:1", "leo": "gate:2", "eva": "gate:3"},
                                                now=50))
        self.assertEqual(b["shadow_marks"]["ana"], {"m": "gate:1", "at": 1})
        self.assertEqual(b["shadow_marks"]["leo"], {"m": "gate:2", "at": 2, "adopted": True})
        self.assertEqual(b["shadow_marks"]["eva"], {"m": "gate:3", "at": 50, "adopted": True})   # esta sí cambió

    def test_marks_never_carry_the_hash(self):
        env = doors.Env(root=tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, env.root, True)
        _put(Path(env.root), "etc/shadow", f"ana:{PW}:1:0:99999:7:::\n")
        m = doors.compute_marks(b"k" * 32, env)["ana"]
        self.assertNotIn(PW[:8], m)
        self.assertEqual(len(m), 64)
        self.assertNotEqual(m, doors.compute_marks(b"j" * 32, env)["ana"])


class TheTwoReadings(unittest.TestCase):
    def test_unknown_is_a_door_for_an_intruder_and_not_for_a_lockout(self):
        box = Box()
        self.addCleanup(box.close)
        apply(box, {"pam_first": "account required pam_exotic_vendor.so"})
        box.modules.add("pam_exotic_vendor.so")
        env = box.env()
        r = doors.check("dt", origin="127.0.0.1", env=env, blocked=set())
        self.assertEqual(r["state"], "unknown")
        self.assertTrue(doors.can_get_in("dt", env=env))

    def test_an_arx_block_on_its_origin_takes_the_ssh_way(self):
        box = Box()
        self.addCleanup(box.close)
        r = doors.check("dt", origin="203.0.113.5", env=box.env(), blocked={"203.0.113.5"})
        self.assertIn("blocked_origin", _whys(r))

    def test_a_plan_that_locks_the_account_or_removes_its_key(self):
        box = Box()
        self.addCleanup(box.close)
        env = box.env()
        self.assertNotEqual(doors.check("dt", origin="127.0.0.1", env=env, blocked=set(),
                                        after={"locked": {"dt"}})["state"], "yes")
        fp = doors.hashlib.sha256(doors.parse_key_line(box.keys[0])["blob"]).hexdigest()
        r = doors.check("dt", origin="127.0.0.1", env=env, blocked=set(),
                        after={"keys_removed": {("/home/dt/.ssh/authorized_keys", fp)}})
        self.assertNotEqual(r["state"], "yes")
        r = doors.check("dt", origin="127.0.0.1", env=env, blocked=set(), after={"units_off": {"ssh.service"}})
        self.assertIn("sshd_off", _whys(r))


class TheConsole(unittest.TestCase):
    def test_only_without_sshd_or_after_a_real_console_login(self):
        box = Box()
        self.addCleanup(box.close)
        box.sshd["pubkeyauthentication"] = "no"
        r = box.check()
        self.assertIn("console_ssh", _whys(r))
        box.console_login = True
        r = box.check()
        self.assertEqual(next(w for w in r["ways"] if w["via"] == "console")["state"], "yes", r)
        box.console_login = False
        box.units_active = {"getty@tty1.service"}
        r = box.check()
        self.assertEqual(next(w for w in r["ways"] if w["via"] == "console")["state"], "yes", r)


class TheGuard(unittest.TestCase):
    """The automatic lock asks doors (the real one) and, when it does not lock, says why, who stays and the order."""

    def test_the_last_one_is_not_locked_and_the_alert_says_why(self):
        from arx.modules.response import accounts_lock
        box = Box(user="bob")
        self.addCleanup(box.close)
        apply(box, {"shell": "/usr/sbin/nologin"})
        env = box.env()
        with mock.patch.object(doors, "ENV", env), \
                mock.patch.object(accounts_lock, "_admin_accounts", lambda: {"alice", "bob"}), \
                mock.patch.object(doors, "context", lambda since: {"origin_of": lambda u: ["127.0.0.1"]}), \
                mock.patch.object(doors, "_blocked_origins", lambda: set()):
            accounts_lock._LOCKOUT_HINT["alice"] = {"since": NOW, "fresh": True}
            self.assertTrue(accounts_lock._leaves_no_admin("alice"))
            text = accounts_lock.lockout_text("alice")
        self.assertIn("bob: no cuenta (su shell no la deja entrar", text)
        self.assertIn("solo por la consola de tu proveedor", text)
        self.assertIn("el cortafuegos no se ha mirado", text)


class MoreRows(unittest.TestCase):
    """Rows of the design without their own measured case."""

    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.close)

    def test_sshd_only_on_this_machine(self):
        self.box.sshd["listenaddress"] = ["127.0.0.1:22", "[::1]:22"]
        self.assertIn("sshd_loopback", _whys(self.box.check()))

    def test_a_star_is_no_password(self):
        self.box.shadow["dt"][1] = "*"
        r = self.box.check()
        self.assertEqual(r["admin"]["why"], "sudo_needs_password")

    def test_from_without_a_known_origin(self):
        apply(self.box, {"key_opts": 'from="127.0.0.1"'})
        self.assertIn("key_from_no_origin", _whys(self.box.check(origin=None)))

    def test_the_password_way(self):
        self.box.sshd["passwordauthentication"] = "yes"
        self.box.keys = []
        r = self.box.check()
        self.assertEqual(next(w for w in r["ways"] if w["via"] == "ssh-password")["state"], "yes", r)
        self.assertEqual(r["state"], "yes")
        self.box.sshd["permitrootlogin"] = "prohibit-password"
        self.box.shadow["dt"][1] = "!" + PW
        r = self.box.check()
        self.assertEqual(next(w for w in r["ways"] if w["via"] == "ssh-password")["why"], "no_password")

    def test_doas_and_su_with_trust(self):
        self.box.sudo_grant = False
        _put(self.box.tmp, "etc/doas.conf", "permit nopass :sudo\n")
        self.assertEqual(self.box.check()["admin"], {"via": "doas", "state": "yes", "why": None, "password": False})
        (self.box.tmp / "etc/doas.conf").unlink()
        _put(self.box.tmp, "etc/pam.d/su", "auth sufficient pam_wheel.so trust group=sudo\n")
        self.assertEqual(self.box.check()["admin"]["via"], "su-trust")
        _put(self.box.tmp, "etc/pam.d/su", "auth required pam_wheel.so group=sudo\n")
        self.assertEqual(self.box.check()["admin"]["why"], "sudo_none")

    def test_never_fails(self):
        def broken(argv):
            raise RuntimeError("boom")
        env = doors.Env(root=str(self.box.tmp), runner=broken, now=NOW, passwd=self.box.passwd,
                        groups=self.box.groups)
        self.box.env()
        r = doors.check("dt", origin="127.0.0.1", env=env, blocked=set())
        self.assertNotEqual(r["state"], "yes")
        self.assertIn("error", _whys(r))


class MoreMeasuredRules(unittest.TestCase):
    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.close)

    def test_a_password_change_needs_a_terminal(self):
        apply(self.box, {"lastchg": 0, "key_opts": "restrict"})
        r = self.box.check()
        self.assertEqual(_ssh(r), "no")
        self.assertIn("password_change_no_password", _whys(r))

    def test_only_the_files_sealed_after_the_start(self):
        base = _sealed_base(self.box, NOW - 30 * 86400, marks={"dt": "gate:m1"})
        for s in base["integrity_files"].values():
            s["at"] = NOW - 60
        r = self.box.check(since=NOW - 3600, base=base, mark="gate:m1", incidents=lambda at, until: False)
        self.assertNotEqual(r["state"], "yes")

    def test_sss_for_a_local_account_is_user_unknown(self):
        apply(self.box, {"pam_first": ["account [default=bad success=ok user_unknown=ignore] pam_sss.so"]})
        self.box.modules.add("pam_sss.so")
        self.assertEqual(self.box.check()["state"], "yes")

    def test_localuser_for_a_local_account(self):
        apply(self.box, {"pam_first": ["account required pam_localuser.so"]})
        self.assertEqual(self.box.check()["state"], "yes")


class WhereTheSealsComeFrom(unittest.TestCase):
    def test_the_gate_answers_with_a_key_of_its_own(self):
        from arx import tpmseal
        from arx.modules import selfprotect
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, True)
        _put(tmp, "etc/shadow", f"ana:{PW}:1:0:99999:7:::\n")
        with mock.patch.object(tpmseal, "_state_key", lambda name, create: (b"g" * 32, "plain")), \
                mock.patch.object(doors, "ENV", doors.Env(root=str(tmp))):
            r = selfprotect.shadow_marks_answer()
        self.assertTrue(r["ok"])
        self.assertEqual(set(r["marks"]), {"ana"})
        self.assertNotIn(PW[:10], json.dumps(r))
        with mock.patch.object(tpmseal, "_state_key", lambda name, create: (None, "lost")):
            self.assertFalse(selfprotect.shadow_marks_answer()["ok"])

    def test_the_sweep_keeps_the_baseline_in_step(self):
        from arx.modules import baseline
        stored = {"meta": {"sealed": True}}
        with mock.patch.object(baseline, "load", lambda: stored), \
                mock.patch.object(baseline, "save", lambda b: stored.update(b)), \
                mock.patch.object(doors, "shadow_marks", lambda: {"ana": "gate:1"}), \
                mock.patch.object(doors, "group_lines", lambda env=None: {"sudo": "sudo:27:ana"}), \
                mock.patch.object(doors, "seal_signature", lambda env=None: ("x",)):
            baseline._seal_sig[0] = None
            self.assertTrue(baseline.refresh_door_seals())
            self.assertFalse(baseline.refresh_door_seals())   # nothing changed on disk: not even read
        self.assertTrue(stored["shadow_marks"]["ana"]["adopted"])
        self.assertEqual(stored["group_seal"]["sudo"]["m"], "sudo:27:ana")
        with mock.patch.object(baseline, "load", lambda: stored), mock.patch.object(baseline, "save", lambda b: None), \
                mock.patch.object(doors, "shadow_marks", lambda: {"ana": "gate:1"}):
            self.assertTrue(baseline.accept("shadow_marks", "ana"))
        self.assertNotIn("adopted", stored["shadow_marks"]["ana"])

    def seal(self, base, marks):
        """`arx learn --seal` con esa base: la que queda guardada."""
        from unittest import mock
        from arx.modules import baseline, integrity, response, sensors, service
        stored = {}
        with contextlib.ExitStack() as st:
            for obj, name, val in (
                    (baseline, "load", lambda: json.loads(json.dumps(base))),
                    (baseline, "save", lambda b: stored.update(json.loads(json.dumps(b)))),
                    (baseline, "maturity", lambda b: {"mature": True, "pct": 100, "missing": []}),
                    (baseline.recon, "collect_users", dict), (baseline.recon, "last_sgid", lambda: None),
                    (baseline.recon, "file_caps", lambda: None), (baseline, "integrity_paths", list),
                    (integrity, "existing", list), (response, "backup_critical", lambda p: 0),
                    (response, "ensure_nft_tracking", lambda: False), (sensors, "kernel_modules", dict),
                    (service, "start_if_pending", lambda: None),
                    (doors, "shadow_marks", lambda: marks), (doors, "group_lines", lambda env=None: {"sudo": "s:27:ana"})):
                st.enter_context(mock.patch.object(obj, name, val))
            st.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(baseline.run(seal=True), 0)
        return stored

    def test_sealing_the_baseline_accepts_the_accounts_there_are(self):
        """Las que hay al sellar son de la base aceptada; el primer barrido, ya sellada, no las ve como nuevas."""
        b = self.seal({"meta": {"samples": 3}, "sets": {}}, {"ana": "gate:1"})
        self.assertTrue(b["meta"]["sealed"])
        self.assertEqual(b["shadow_marks"]["ana"]["m"], "gate:1")
        self.assertNotIn("adopted", b["shadow_marks"]["ana"])
        self.assertNotIn("adopted", b["group_seal"]["sudo"])
        self.assertFalse(doors.refresh_seals(b, "shadow_marks", {"ana": "gate:1"}))

    def test_sealing_it_again_does_not_accept_what_changed_since(self):
        b = self.seal({"meta": {"samples": 3}, "sets": {}}, {"ana": "gate:1"})
        b = self.seal(b, {"ana": "gate:2", "eva": "gate:3"})
        self.assertTrue(b["shadow_marks"]["ana"]["adopted"])
        self.assertTrue(b["shadow_marks"]["eva"]["adopted"])


class SecondReview(unittest.TestCase):
    """What the review of puertas found (the high and the medium ones), in the public suite."""

    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.close)

    def _closing(self, r):
        return any(w["state"] in ("yes", "unknown") for w in r["ways"])

    def test_a_key_far_down_a_big_file_or_with_a_long_comment_counts(self):
        self.box.keys = ["# " + "x" * 1000] * 1100 + [_ed25519()]
        self.assertEqual(self.box.check()["state"], "yes")
        self.box.keys = [_ed25519() + " " + "c" * (2 << 20)]
        self.assertEqual(self.box.check()["state"], "yes")

    def test_a_keys_file_past_the_limit_is_unknown_never_no(self):
        with mock.patch.object(doors, "KEYS_MAX_BYTES", 100):
            self.box.keys = ["# " + "x" * 200, _ed25519()]
            r = self.box.check()
        self.assertEqual(_ssh(r), "unknown")
        self.assertIn("keys_unknown", _whys(r))

    def test_a_read_that_does_not_answer_is_unknown(self):
        from arx.modules import fsworker
        with mock.patch.object(fsworker, "call", lambda req, deadline_s=0, anyos=False: None):
            r = self.box.check()
        self.assertEqual(_ssh(r), "unknown")
        self.assertTrue(self._closing(r))

    def test_a_keys_file_that_is_a_link_is_followed_as_sshd_does(self):
        real = self.box.tmp / "home/dt/keys.real"
        self.box.env()
        ak = self.box.tmp / "home/dt/.ssh/authorized_keys"
        real.write_text(_ed25519() + "\n", encoding="utf-8")
        os.chmod(real, 0o600)
        ak.unlink()
        os.symlink(real, ak)
        self.box.keys = None
        r = doors.check("dt", origin="127.0.0.1", env=doors.Env(root=str(self.box.tmp), runner=self.box.runner,
                                                                now=NOW, modules=self.box.modules,
                                                                passwd=self.box.passwd, groups=self.box.groups),
                        blocked=set())
        self.assertEqual(r["state"], "yes", r)

    def test_forcecommand_chroot_and_permittty(self):
        for k, v, why in (("forcecommand", "internal-sftp", "sshd_forcecommand"),
                          ("chrootdirectory", "/srv/sftp", "sshd_chroot")):
            box = Box()
            self.addCleanup(box.close)
            box.sshd[k] = v
            r = box.check()
            self.assertEqual(r["state"], "unknown", (k, r))
            self.assertIn(why, _whys(r))
        self.box.sshd["permittty"] = "no"
        self.box.sudo_defaults = ["requiretty"]
        self.box.units_active = {"ssh.service"}
        self.assertEqual(self.box.check()["admin"]["why"], "sudo_requiretty")

    def test_sshd_is_asked_per_listener_with_the_address_as_host(self):
        seen = []
        run = self.box.runner
        self.box.runner = lambda argv: (seen.append(argv) if argv[1:2] == ["-T"] else None) or run(argv)
        self.box.sshd["listenaddress"] = ["0.0.0.0:22", "0.0.0.0:2222"]
        self.box.check(origin="203.0.113.9")
        specs = [dict(kv.split("=", 1) for kv in a[3].split(",")) for a in seen]
        self.assertEqual({s["lport"] for s in specs}, {"22", "2222"})
        self.assertTrue(all(s["host"] == s["addr"] == "203.0.113.9" and "laddr" in s for s in specs))

    def test_a_255_that_sshd_t_accepts_is_unknown_and_one_it_refuses_is_no(self):
        run = self.box.runner
        self.box.runner = lambda argv: (255, "", "lport not in spec") if argv[1:2] == ["-T"] else run(argv)
        r = self.box.check()
        self.assertEqual(_ssh(r), "unknown")
        self.assertIn("sshd_unknown", _whys(r))
        self.box.sshd_fails = True
        self.assertIn("sshd_config_invalid", _whys(self.box.check()))

    def test_without_an_origin_what_depends_on_it_is_unknown(self):
        self.box.sshd["allowusers"] = ["dt@10.0.0.0/8"]
        r = self.box.check(origin=None)
        self.assertEqual(_ssh(r), "unknown")
        self.assertIn("depends_on_origin", _whys(r))
        box = Box()
        self.addCleanup(box.close)
        box.match = {doors.TEST_ORIGIN: {"pubkeyauthentication": "no"}}
        self.assertEqual(_ssh(box.check(origin=None)), "unknown")
        self.assertTrue(doors.can_get_in("dt", env=box.env(), origins=["198.51.100.20"]))

    def test_restricted_keys_are_doors_for_an_intruder(self):
        for line in ('command="/bin/bash -i" ' + _ed25519(), "cert-authority " + _ed25519(7)):
            self.box.keys = [line]
            r = self.box.check(origin=None)
            self.assertTrue(self._closing(r), line)
            self.assertNotEqual(r["state"], "yes")
        self.box.keys = ['from="*" ' + _ed25519()]
        self.assertEqual(self.box.check(origin=None)["state"], "yes")
        self.box.sshd["authorizedkeyscommand"] = "/usr/bin/sss_ssh_authorizedkeys"
        self.box.keys = []
        r = self.box.check()
        self.assertIn("keys_from_elsewhere", _whys(r))

    def test_an_opening_bracket_is_a_letter_for_sshd(self):
        self.box.sshd["allowusers"] = ["[dt]"]
        self.assertIn("sshd_allowusers", _whys(self.box.check()))

    def test_the_first_seal_counts_the_incidents_between_it_and_this_one(self):
        since = NOW - 3600
        base = _sealed_base(self.box, NOW - 30 * 86400, adopted=True, marks={"dt": "gate:m1"})
        seen = []
        r = self.box.check(since=since, base=base, mark="gate:m1",
                           incidents=lambda at, until: seen.append((at, until)) or False)
        self.assertEqual(r["state"], "yes")
        self.assertTrue(seen and all(u == since for _a, u in seen))
        r = self.box.check(since=since, base=base, mark="gate:m1", incidents=lambda at, until: True)
        self.assertNotEqual(r["state"], "yes")


class ThirdReview(unittest.TestCase):
    """Closing an intruder's doors leaves none out: a blocked address, a Match block for some addresses, a
    configuration sshd would not start with."""

    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.close)

    def _conf(self, text, rel="etc/ssh/sshd_config"):
        _put(self.box.tmp, rel, text)

    def _probes(self):
        env = self.box.env()
        return doors.origin_probes(env, doors.sshd_effective(env, self.box.user, "198.51.100.7"))

    def test_a_blocked_address_still_leaves_the_account_open(self):
        with mock.patch.object(doors, "_blocked_origins", lambda: {"203.0.113.9"}):
            self.assertIn("blocked_origin", _whys(doors.check(self.box.user, origin="203.0.113.9",
                                                              env=self.box.env())))
            self.assertTrue(doors.can_get_in(self.box.user, env=self.box.env(), origins=["203.0.113.9"]))

    def test_each_stretch_a_match_block_tells_apart_is_asked_about(self):
        self._conf("Include sshd_config.d/*.conf\n")
        self._conf("Match Address 10.20.30.0/24,!10.20.30.128/25 User dt\n    PasswordAuthentication yes\n"
                   "Match Host 172.31.*\n    PasswordAuthentication yes\nMatch Host *.example.com\n",
                   "etc/ssh/sshd_config.d/50-inside.conf")
        probes, exact = self._probes()
        self.assertTrue(exact)
        for want in ("10.20.30.1", "10.20.30.129", "172.31.0.1"):
            self.assertIn(want, probes)
        self.assertLessEqual(len(probes), doors.ORIGIN_PROBES_MAX)

    def test_a_password_only_from_some_addresses_is_a_door_and_the_key_stays_the_owners(self):
        self.box.sshd["passwordauthentication"] = "no"
        self._conf("Match Address 10.20.30.0/24\n    PasswordAuthentication yes\n")
        self.box.match["10.20.30.1"] = {"passwordauthentication": "yes"}
        r = self.box.check(origin=None)
        ways = {w["via"]: w for w in r["ways"]}
        self.assertEqual(ways["ssh-password"]["state"], "unknown")
        self.assertEqual(ways["ssh-password"]["why"], "depends_on_origin")
        self.assertEqual(ways["ssh-key"]["state"], "yes")     # from every address: it still counts for the owner
        self.box.keys = []
        self.assertTrue(doors.can_get_in(self.box.user, env=self.box.env(), origins=None))

    def test_what_cannot_be_told_apart_is_unknown(self):
        for text in ("Match Address 10.*.0.1\n", "Match Host 10.0.0.?\n"):
            self._conf(text)
            self.assertFalse(self._probes()[1], text)
            self.assertEqual(_ssh(self.box.check(origin=None)), "unknown", text)
        self._conf("UseDNS yes\nMatch Host *.example.com\n")
        self.box.sshd["usedns"] = "yes"
        self.assertFalse(self._probes()[1])
        del self.box.sshd["usedns"]
        self._conf("".join(f"Match Address 10.0.{i}.7\n" for i in range(doors.ORIGIN_PROBES_MAX)))
        self.assertFalse(self._probes()[1])
        self._conf("Include sshd_config.d/*.conf\n")
        self._conf("#" * ((1 << 20) + 1) + "\n", "etc/ssh/sshd_config.d/big.conf")
        self.assertFalse(self._probes()[1])

    def test_an_address_sshd_does_not_answer_for_is_unknown(self):
        real = self.box.runner

        def run(argv):
            if argv[1:2] == ["-T"] and "addr=172.16.0.1," in argv[3]:
                return 255, "", "no"
            return real(argv)
        self.box.runner = run
        self.assertEqual(_ssh(self.box.check(origin=None)), "unknown")
        self.assertEqual(_ssh(self.box.check(origin="198.51.100.7")), "yes")

    def test_from_the_intruders_own_address_and_from_any_other(self):
        self.box.keys = []
        self.box.match["203.0.113.9"] = {"passwordauthentication": "yes"}   # what only its own address gets
        self.assertTrue(doors.can_get_in(self.box.user, env=self.box.env(), origins=["203.0.113.9"]))
        self.box.match = {"10.0.0.1": {"passwordauthentication": "yes"}}   # and what another address gets
        self.assertTrue(doors.can_get_in(self.box.user, env=self.box.env(), origins=["203.0.113.9"]))
        self.box.match = {}
        self.assertFalse(doors.can_get_in(self.box.user, env=self.box.env(), origins=["203.0.113.9"]))


class WhatStillLived(unittest.TestCase):
    """What the mutations of the third review found without a test."""

    def setUp(self):
        self.box = Box()
        self.addCleanup(self.box.close)

    def _partly(self, drop):
        from arx.modules import fsworker
        real = fsworker.call
        return mock.patch.object(fsworker, "call", lambda req, deadline_s=0, **kw: None if drop(req)
                                 else real(req, deadline_s=deadline_s, **kw))

    def test_a_keys_file_that_does_not_answer_when_read_is_unknown(self):
        with self._partly(lambda req: req["op"] == "read"):
            r = self.box.check()
        self.assertEqual(_ssh(r), "unknown")
        self.assertIn("keys_unknown", _whys(r))

    def test_a_folder_on_the_way_that_does_not_answer_is_unknown(self):
        with self._partly(lambda req: req["op"] == "stat" and req["path"].endswith("/.ssh")):
            r = self.box.check()
        self.assertEqual(_ssh(r), "unknown")
        self.assertIn("keys_unknown", _whys(r))

    def test_the_groups_a_login_gets_count(self):
        env = self.box.env()
        with mock.patch.object(doors.Env, "user_groups", lambda self, user, gid: {"ldapadmins"}):
            self.assertIn("ldapadmins", doors.groups_of(env, self.box.user, 1001))
            self.box.sshd["denygroups"] = ["ldapadmins"]
            self.assertEqual(_ssh(self.box.check()), "no")

    def test_a_bracket_is_a_letter_for_sshd(self):
        self.box.sshd["allowusers"] = ["d[t]"]
        self.assertEqual(_ssh(self.box.check()), "no")
        del self.box.sshd["allowusers"]
        self.box.sshd["denyusers"] = ["d[t]"]
        self.assertEqual(_ssh(self.box.check()), "yes")

    def test_only_the_incidents_before_the_time_asked_count(self):
        from arx.modules.response import findings_store
        found = {"f1": {"sev": "high", "first_seen": 2000.0}}
        with mock.patch.object(findings_store, "load_findings", lambda: found):
            self.assertTrue(doors._incident_since(1000.0, 3000.0))
            self.assertFalse(doors._incident_since(1000.0, 1500.0))
            self.assertTrue(doors._incident_since(1000.0))
