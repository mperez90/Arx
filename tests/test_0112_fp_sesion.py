"""Abrir una sesión no es un ataque (0.1.2): lo que systemd hace por su cuenta al empezar la sesión de cualquier cuenta, y
el equipo dado de alta con `arx remote` que entra con su llave.

El programa del guardián de módulos se ejecuta en una máquina de prueba; nada de esto toca el núcleo ni la red.
"""
import contextlib
import json
import os
import struct
import sys
import tempfile
import threading
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_0112_gaterelay import ByteVM  # noqa: E402

from arx.modules import bpflsm, guard, integrity, kcover, kshield, modguard, procid, remote, selfprotect  # noqa: E402
from arx.modules import sensors  # noqa: E402

UID = 1003
EXE = struct.pack("<QII", 777, 0xfe00001, 4242) + struct.pack("<Q", 1_700_000_000)
WHO = {"mm": 8, "exe_file": 16, "f_inode": 24, "i_ino": 32, "i_sb": 40, "s_dev": 48, "ctime_sec": 56, "ctime_nsec": 64,
       "ctime_nsec_w": 4, "task_cred": 72, "cap_effective": 80, "real_parent": 88, "tgid": 96}
OFF = {"arg": {"bpf": 0, "attr": 1}, "loginuid": 104, "who": WHO}
SESSION, OWN_CG = 5001, 9009
MAPS = {"ids": 3, "procs": 4, "denied": 5, "state": 6, "loads": 7, "seq": 8, "marked": 9, "sessions": 10,
        "nonadmins": 11, "admins": 12, "slices": 13}
KEYS = {"ids": 8, "sessions": 8, **dict.fromkeys(("procs", "denied", "state", "loads", "seq", "marked", "nonadmins",
                                                  "admins", "slices"), 4)}
FDS = {k: MAPS[k] for k in ("marked", "sessions", "nonadmins", "admins", "slices")}


class LoadVM(ByteVM):
    """Con la tarea por BTF, los cgroups y el registro de cargas entero."""
    caps, ppid, exe = 0, 1, EXE

    def helper(self, n, r):
        if n == bpflsm.HELPER_CURRENT_TASK_BTF:
            return self.task[0]
        if n == bpflsm.HELPER_KTIME:
            return 100
        if n == bpflsm.HELPER_CGROUP_ID:
            return OWN_CG
        if n == bpflsm.HELPER_ANCESTOR_CGROUP:
            return {2: SESSION, 3: SESSION + 1}[r[1]]
        if n == bpflsm.HELPER_UID_GID:
            return UID << 32 | UID
        if n == bpflsm.HELPER_MAP_UPDATE and self._name(r[1]) == "loads":
            key = bytes(self.mem.get(r[2] + i, 0) for i in range(4))
            self.tables["loads"][key] = bytes(self.mem.get(r[3] + i, 0) for i in range(modguard.LOADS_VALUE))
            return 0
        return super().helper(n, r)

    def run(self, code, ctx):
        # una suma de dos registros (tipo | instrucciones << 32), que el subconjunto de la máquina no tiene
        out = bytearray(code)
        for i in range(0, len(out), 8):
            if out[i] == 0x0F:
                out[i] = 0x4F
        return super().run(bytes(out), ctx)


def load(off=OFF, enforce=True, nonadmin=True, **who):
    """(lo que dice el programa, lo que queda en el registro) de una carga de un proceso de la cuenta UID."""
    task, mm, f, inode, sb, cred, parent = (0x6000 + 0x100 * i for i in range(7))
    tables = {"loads": {}, "nonadmins": {struct.pack("<I", UID): b"\1\0\0\0"} if nonadmin else {},
              "slices": {struct.pack("<I", UID): struct.pack("<Q", SESSION)},
              "state": {struct.pack("<I", 0): struct.pack("<QQQQ", 0, 0, 0, modguard.BPF_F_ENFORCE if enforce else 0)}}
    vm = LoadVM(MAPS, tables, KEYS, 4242, task=[task])
    ino, dev, nsec, sec = struct.unpack("<QIIQ", EXE)
    for at, size, v in ((task + WHO["mm"], 8, who.get("mm", mm)), (mm + WHO["exe_file"], 8, f),
                        (f + WHO["f_inode"], 8, inode), (inode + WHO["i_ino"], 8, ino), (inode + WHO["i_sb"], 8, sb),
                        (sb + WHO["s_dev"], 4, dev), (inode + WHO["ctime_sec"], 8, sec),
                        (inode + WHO["ctime_nsec"], 4, nsec), (task + WHO["task_cred"], 8, cred),
                        (cred + WHO["cap_effective"], 8, who.get("caps", 0)), (task + WHO["real_parent"], 8, parent),
                        (parent + WHO["tgid"], 4, who.get("ppid", 1)), (task + OFF["loginuid"], 4, UID)):
        vm.put(at, size, v)
    ctx, attr = 0x1000, 0x2000
    vm.put(ctx, 8, modguard.BPF_PROG_LOAD)
    vm.put(ctx + 8, 8, attr)
    vm.put(attr, 4, 8)          # cgroup_skb
    vm.put(attr + 4, 4, 2)      # dos instrucciones
    code = modguard.bpf_program(off, 3, 4, 5, 6, FDS, 7, 8)
    return vm.run(code, ctx), tables["loads"][struct.pack("<I", 4242)]


class WhoLoadsAProgram(unittest.TestCase):
    """El núcleo apunta con cada carga quién la hizo: su ejecutable, sus capacidades, su padre y su cgroup."""

    def test_it_is_written_with_the_load(self):
        got, v = load(caps=1 << 35, ppid=1)
        self.assertEqual(got, "deny")                              # quien no administra: negada, como siempre
        self.assertEqual(len(v), modguard.LOADS_VALUE)
        self.assertEqual(v[modguard.L_EXE:modguard.L_EXE + 24], EXE)
        self.assertEqual(struct.unpack_from("<QQQ", v, modguard.L_CAPS), (1 << 35, 1, OWN_CG))
        n, _kt, ug, lu, cg, ti, dec = struct.unpack_from("<QQQQQQQ", v)
        self.assertEqual((n, ug & 0xFFFFFFFF, lu, cg, ti, dec), (1, UID, UID, SESSION, 8 | 2 << 32, 1))

    def test_what_could_not_be_read_whole_leaves_no_cgroup(self):
        got, v = load(mm=0)
        self.assertEqual(got, "deny")
        self.assertEqual(struct.unpack_from("<Q", v, modguard.L_CG)[0], 0)

    def test_without_those_fields_the_load_is_judged_the_same(self):
        got, v = load(off={**OFF, "who": None})
        self.assertEqual(got, "deny")
        self.assertEqual(v[modguard.L_EXE:], b"\0" * (modguard.LOADS_VALUE - modguard.L_EXE))
        self.assertEqual(struct.unpack_from("<Q", v, 48)[0], 1)

    def test_only_who_is_known_not_to_administer_is_refused(self):
        self.assertEqual(load(nonadmin=False)[0], "allow")
        self.assertEqual(load(enforce=False)[0], "allow")

    def test_the_fields_come_from_btf_all_or_none(self):
        class Btf:
            def __init__(self, missing=()):
                self.missing = missing

            def member(self, struct_, name):
                return None if name in self.missing else 8
        self.assertEqual(set(modguard._who_fields(Btf())), set(WHO))
        for name in ("cap_effective", "real_parent", "exe_file"):
            self.assertIsNone(modguard._who_fields(Btf((name,))), name)

    def test_a_kernel_that_does_not_accept_them_loads_without_them(self):
        tried = []

        def prog_load(code, hook, name):
            tried.append(name)
            if tried.count(b"arx_mod_bpf") == 1 and name == b"arx_mod_bpf":
                raise bpflsm.BpfError(13, "no")
            return 40 + len(tried), ""
        off = {**OFF, "hooks": {"read": 1, "load": 2, "bpf": 3}, "arg": {**OFF["arg"], "read": 1, "load": 0}}
        with mock.patch.object(modguard, "offsets", lambda btf: dict(off)), \
                mock.patch.object(modguard.b, "BTF", mock.Mock()), \
                mock.patch.object(modguard.b, "map_create", mock.Mock(side_effect=range(20, 40))), \
                mock.patch.object(modguard.b, "attach", lambda fd: 90), \
                mock.patch.object(modguard.b, "prog_load", prog_load):
            mg = modguard.ModGuard(maps=mock.Mock(fds_dict=lambda: FDS), btf_path=os.devnull)
        self.assertTrue(mg.bpf_loads)
        self.assertIsNone(mg.off["who"])
        self.assertEqual(tried.count(b"arx_mod_bpf"), 2)


class TheSessionManager(unittest.TestCase):
    """`systemd --user` es el programa de systemd lanzado por el PID 1 en la unidad de esa cuenta, sin capacidades."""
    UNIT = f"user.slice/user-{UID}.slice/user@{UID}.service"

    def setUp(self):
        self.cgroups = {f"{self.UNIT}/init.scope": 71, self.UNIT: 72, f"{self.UNIT}/app.slice/x.service": 73,
                        f"user.slice/user-{UID}.slice/session-4.scope": 74,
                        "user.slice/user-1004.slice/user@1004.service/init.scope": 75}
        self.trusted = {"/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd-executor"}
        for p in (mock.patch.object(modguard.b, "cgroup_id", lambda p, *a: self.cgroups.get(p)),
                  mock.patch.object(procid, "trusted_file", lambda p, *a: p if p in self.trusted else None),
                  mock.patch.object(kshield, "exe_key_of",
                                    lambda p, *a: EXE if p == "/usr/lib/systemd/systemd" else b"x" * 24)):
            p.start()
            self.addCleanup(p.stop)

    def manager(self, uid=UID, loginuid=UID, caps=0, ppid=1, cg=71, exe=EXE):
        return modguard.session_manager(uid, loginuid, caps, ppid, cg, exe)

    def test_it_is_recognised_in_its_unit(self):
        self.assertEqual(self.manager(), "/usr/lib/systemd/systemd")
        self.assertEqual(self.manager(cg=72), "/usr/lib/systemd/systemd")
        self.assertEqual(self.manager(caps=1 << 35), "/usr/lib/systemd/systemd")     # cap_wake_alarm no carga nada

    def test_each_condition_counts(self):
        for name, kw in (("otro ejecutable", {"exe": b"y" * 24}), ("lanzado por otro", {"ppid": 900}),
                         ("un servicio suyo", {"cg": 73}), ("una sesión de consola", {"cg": 74}),
                         ("la unidad de otra cuenta", {"cg": 75}), ("sin cgroup", {"cg": 0}),
                         ("otra sesión", {"loginuid": 1004}), ("sin sesión", {"loginuid": 0xFFFFFFFF}),
                         ("con cap_bpf", {"caps": 1 << 39}), ("con cap_sys_admin", {"caps": 1 << 21}),
                         ("con cap_perfmon", {"caps": 1 << 38}), ("con cap_net_admin", {"caps": 1 << 12})):
            self.assertIsNone(self.manager(**kw), name)
        self.trusted.clear()
        self.assertIsNone(self.manager(), "un fichero que no es de fiar")

    def test_a_cgroup_that_is_not_there_matches_nothing(self):
        self.cgroups.clear()
        self.assertIsNone(self.manager(cg=0))
        self.assertIsNone(self.manager(cg=71))

    def drain(self, **who):
        _got, v = load(**who)
        mg = modguard.ModGuard.__new__(modguard.ModGuard)
        mg.loads_fd, mg.seq_fd = 7, None
        store = {struct.pack("<I", 4242): v}
        with mock.patch.object(modguard.b, "map_items", lambda fd, ks, vs, limit=0: dict(store)), \
                mock.patch.object(modguard.b, "map_delete", lambda fd, k: store.pop(k, None)):
            return mg.loads()

    def test_the_record_says_so(self):
        self.cgroups[f"{self.UNIT}/init.scope"] = OWN_CG
        self.assertEqual(self.drain()[0]["manager"], "/usr/lib/systemd/systemd")
        self.assertNotIn("manager", self.drain(ppid=50)[0])
        self.assertEqual(self.drain(ppid=50)[0]["decision"], "denied")


class WhatIsSaidOfIt(unittest.TestCase):
    EV = {"action": "kernel_code", "kind": "bpf_load", "decision": "denied", "class": "nonadmin", "pid": 9, "uid": UID,
          "loginuid": UID, "comm": "systemd", "prog_type": 8, "insns": 2, "n": 1, "user": "ana"}

    def setUp(self):
        p = mock.patch.object(kcover, "inspect_bpf_soon")
        p.start()
        self.addCleanup(p.stop)

    def said(self, state, **e):
        with mock.patch.object(procid, "package_state", lambda path: state):
            return modguard.findings([{**self.EV, **e}])

    def test_nothing_of_the_session_manager(self):
        for state in ("intact", None):
            self.assertEqual(self.said(state, manager="/usr/lib/systemd/systemd"), [], state)

    def test_one_that_is_not_as_its_package_left_it_is_told(self):
        for state in ("modified", "foreign"):
            got = self.said(state, manager="/usr/lib/systemd/systemd")
            self.assertEqual([(f["kind"], f["sev"]) for f in got], [("bpf_load", "crit")], state)

    def test_anyone_else_is_told_whatever_its_name(self):
        self.assertEqual([(f["kind"], f["sev"]) for f in self.said("intact")], [("bpf_load", "crit")])

    def test_the_gate_counts_them(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._count_session_probes([{"manager": "/usr/lib/systemd/systemd", "n": 3}, {"n": 5}])
        k._count_session_probes([{"manager": "/usr/lib/systemd/systemd", "n": 1}])
        self.assertEqual(k.session_probes, 4)

    def test_systemd_executor_opens_sessions(self):
        self.assertIn("systemd-executor", kcover.PAM_PROGRAMS)


class TheKeysOfTheEnrolledDevices(unittest.TestCase):
    """La cuenta de `arx remote` la llevan las llaves de los equipos dados de alta: entrar con una es lo suyo."""
    FP, OTHER = "SHA256:" + "a" * 43, "SHA256:" + "b" * 43

    def setUp(self):
        d = tempfile.mkdtemp()
        import shutil
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"), "ARX_CONFIG_DIR": os.path.join(d, "c")})
        env.start()
        self.addCleanup(env.stop)
        self.home = os.path.join(d, "remote")
        self.keys = os.path.join(self.home, ".ssh", "authorized_keys")
        os.makedirs(os.path.dirname(self.keys))
        self.reg = {"devices": {
            "d1": {"id": "d1", "name": "portatil", "fp": self.FP, "key": "ssh-ed25519 AAAA", "added": 1},
            "d2": {"id": "d2", "name": "viejo", "fp": self.OTHER, "key": "ssh-ed25519 BBBB", "added": 1,
                   "disabled": True}}}
        self.answer, self.governed = {"same": True}, True
        self.asked = []

        def ask(req, timeout=0):
            self.asked.append(req)
            return self.answer
        from arx import accounts
        pw = mock.Mock(pw_dir=self.home, pw_uid=999)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        for p in (mock.patch.object(remote, "HOME", self.home), mock.patch.object(remote, "AUTH_KEYS", self.keys),
                  mock.patch.object(remote, "render_keys", lambda reg, arx: json.dumps(reg, sort_keys=True)),
                  mock.patch.object(remote, "_arx_path", lambda: "/usr/bin/arx"),
                  mock.patch.object(selfprotect, "ask_gate", ask),
                  mock.patch.object(accounts, "governed", lambda: self.governed),
                  mock.patch("pwd.getpwnam", lambda u: pw)):
            stack.enter_context(p)
        self.write()

    def write(self, text=None):
        text = json.dumps(self.reg, sort_keys=True) if text is None else text
        with open(self.keys, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        os.makedirs(os.path.dirname(remote._registry_path()), exist_ok=True)
        with open(remote._registry_path(), "w", encoding="utf-8", newline="\n") as f:
            json.dump(self.reg, f)

    def test_the_active_ones(self):
        self.assertEqual(remote.vouched_keys(), {self.FP: "portatil"})
        self.assertEqual((self.asked[0]["op"], self.asked[0]["file"]), ("base", "remote"))

    def test_the_list_has_to_be_the_one_the_gate_knows(self):
        self.answer = {"same": False}
        self.assertEqual(remote.vouched_keys(), {})
        self.answer = None                                     # el gate no contesta: con cuentas, ninguna
        self.assertEqual(remote.vouched_keys(), {})
        self.governed = False
        self.assertEqual(remote.vouched_keys(), {self.FP: "portatil"})

    def test_the_file_has_to_be_the_one_of_that_list(self):
        with open(self.keys, "a", encoding="utf-8", newline="\n") as f:
            f.write("\nssh-ed25519 CCCC\n")
        self.assertEqual(remote.vouched_keys(), {})
        os.remove(self.keys)
        self.assertEqual(remote.vouched_keys(), {})

    def test_they_are_known_identities_of_that_account(self):
        self.assertEqual(integrity.ssh_identities("arx-admin", {}), ({self.FP}, set()))
        with mock.patch.object(remote, "AUTH_KEYS", "/otro/authorized_keys"):
            self.assertEqual(integrity.ssh_identities("arx-admin", {}), (set(), set()))

    def test_the_login_says_which_device(self):
        access = {"method": "publickey", "fingerprint": self.FP}
        self.assertEqual(guard._remote_device("arx-admin", access), "portatil")
        self.assertIsNone(guard._remote_device("arx-admin", {"method": "publickey", "fingerprint": self.OTHER}))
        self.assertIsNone(guard._remote_device("arx-admin", None))
        with mock.patch.object(remote, "HOME", "/otra"):
            self.assertIsNone(guard._remote_device("arx-admin", access))
        f = sensors.known_login_finding("arx-admin@10.0.0.7", access, None, device="portatil")
        self.assertEqual((f["sev"], f["kind"]), ("low", "login_known"))
        self.assertIn("portatil", f["detail"])
        self.assertIn("arx remote", f["why"])
        plain = sensors.known_login_finding("ana@10.0.0.7", access, None)
        self.assertNotIn("arx remote", plain["detail"] + plain["why"])


class TheKeeperReads(unittest.TestCase):
    def test_who_tried_is_looked_at_while_it_is_there(self):
        from arx.modules import secretreads
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock = threading.Lock()
        k.sec = mock.Mock(fds={"tries": 5})
        looked = []
        with mock.patch.object(bpflsm, "peek_tries", lambda fd: [(70, 253), (71, 9), (72, 251)]), \
                mock.patch.object(selfprotect, "_exe", lambda pid: f"/usr/bin/p{pid}"), \
                mock.patch.object(secretreads, "describe", lambda pid, exe: looked.append(pid) or {"exe_id": [1, pid]}):
            k._peek_readers()
            k._peek_readers()
            self.assertEqual(looked, [70, 72])                   # una vez cada uno, y solo los de estos ficheros
        with mock.patch.object(selfprotect, "_exe", lambda pid: None):   # ya terminó: lo que se vio al momento
            self.assertEqual(k._reader(70), {"exe": "/usr/bin/p70", "exe_id": [1, 70]})
            self.assertEqual(k._reader(80)["exe"], None)

    def test_peeking_takes_nothing_out(self):
        store = {struct.pack("<I", 253 << 24 & 0xFFFFFFFF | 70): struct.pack("<QQQQ", 2, 253, 9, 0) + b"\0" * 16,
                 struct.pack("<I", bpflsm.TRIES_LOST): b"\0" * 48}
        with mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, limit=0: dict(store)):
            got = bpflsm.peek_tries(5)
        self.assertEqual([sig for _pid, sig in got], [253])
        self.assertEqual(len(store), 2)


if __name__ == "__main__":
    unittest.main()
