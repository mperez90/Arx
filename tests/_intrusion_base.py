"""Ayuda de las pruebas de la cadena por cuenta (intrusion.py): cuentas y procesos de mentira y un Base que aísla el
estado y sustituye lo que tocaría el sistema (bloquear, señalar, poner en cuarentena) por listas que la prueba mira.
Sin pruebas propias: lo heredan las clases que las tienen."""
import os
import pwd
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import notify  # noqa: E402
from arx.modules import intrusion, response  # noqa: E402

ACCOUNTS = {  # nombre: (uid, shell)
    "root": (0, "/bin/bash"), "alice": (1000, "/bin/bash"), "test": (1001, "/bin/bash"),
    "www-data": (33, "/usr/sbin/nologin"), "bob": (1002, "/bin/bash")}
OWNERS = {44232: "test", 5150: "www-data", 1: "root", 777: "root", 4242: "alice"}

def _pw(name, uid, shell):
    return pwd.struct_passwd((name, "x", uid, uid, "", f"/home/{name}", shell))


def getpwnam(name):
    if name not in ACCOUNTS:
        raise KeyError(name)
    return _pw(name, *ACCOUNTS[name])


def getpwuid(uid):
    for name, (u, shell) in ACCOUNTS.items():
        if u == int(uid):
            return _pw(name, u, shell)
    raise KeyError(uid)



class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.records, self.locked, self.tier2, self.killed, self.kept, self.blocked = [], [], [], [], [], []
        intrusion._priv_cache.clear()
        intrusion._unattributed.clear()

        def contain_identity(finding, decided_by, verdict=None, cfg=None, indefinite_origin=False):
            self.locked.append((finding["target"]["user"], decided_by))
            return {"summary": f"cuenta {finding['target']['user']} bloqueada", "locked": True}

        patches = [
            mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d}),
            mock.patch.object(intrusion.pwd, "getpwnam", getpwnam),
            mock.patch.object(intrusion.pwd, "getpwuid", getpwuid),
            mock.patch.object(intrusion, "_owner_of_pid", lambda pid: OWNERS.get(pid)),
            mock.patch.object(response, "_admin_accounts", lambda: {"root", "alice"}),
            mock.patch.object(response, "record", lambda e: self.records.append(e)),
            mock.patch.object(response, "contain_identity", contain_identity),
            mock.patch.object(response, "_block_origin",
                              lambda ip, user, cfg, locked=True, indefinite=False: self.blocked.append(ip) or f"{ip} bloqueada"),
            mock.patch.object(response, "_execute_tier2", lambda f: self.tier2.append(f) or "a la cuarentena"),
            mock.patch.object(response, "_kill_and_quarantine", lambda f: self.fail("nunca por programa")),
            mock.patch.object(response, "_signal", lambda pid, sig, **k: self.killed.append((pid, k)) or True),
            mock.patch.object(response, "end", lambda who: self.killed.extend(who.items()) or sorted(who)),
            mock.patch.object(response, "_is_own_process", lambda pid: False),
            mock.patch.object(intrusion.os.path, "isfile", lambda p: True),
            mock.patch.object(response, "quarantine_file",
                              lambda path, source=None, remove=True, **k: self.kept.append((path, source, remove))
                              or f"/var/lib/arx/vault/quarantine/{os.path.basename(path)}.q"),
            mock.patch.object(response, "_pids_for_exe", lambda exe, births=None: []),
            mock.patch.object(notify, "channels", lambda cfg=None: []),
            # 03-H3: sin sesiones vivas que el kernel o logind confirmen (lo de verdad, en test_0112_cont_identity)
            mock.patch.object(response, "has_live_session", lambda user, origin="": False),
            mock.patch.object(response, "session_origins", lambda user: set()),
            # lo que recorre el sistema de verdad, aparte (el runner de la CI es el uid 1001, el «test» de aquí)
            mock.patch.object(intrusion, "_cut_c2", lambda user, actor, extra=None: []),
            mock.patch.object(intrusion, "_artifact_c2", lambda user: []),
            mock.patch.object(intrusion, "_sweep_drops", lambda user, ran=(): []),
            mock.patch.object(intrusion, "_drop_jobs", lambda user: []),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.now = response._now()

    def step(self, findings, enforce=True, cfg=None, at=0):
        return intrusion.step(findings, cfg or {}, enforce, now=self.now + timedelta(seconds=at))

    def incidents(self):
        return [r for r in self.records if r.get("finding_kind") == "intrusion"]
