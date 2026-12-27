"""0.1.2 · la memoria del núcleo con la autoprotección puesta: leerla pide la ventana de módulos a cualquier sesión.

Los programas de verdad de kshield (kcore, /dev/mem, BPF que lee el núcleo, kprobes, hibernar) y de modguard (los tipos de
programa BPF que siguen punteros del núcleo), corridos por el intérprete de test_0112_kexec_ventana.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import (bpfgrant, bpflsm as b, doctor, kguard as k, kshield as s, modguard as m, rootcheck,  # noqa: E402
                         selfprotect, triage)
from test_0112_cuentas_gate import _Gate  # noqa: E402
from test_0112_kexec_ventana import IDENT, KEXEC, NOW, OFF, START, UNSET, USER_CG, Run  # noqa: E402

REASONS = {"LOCKDOWN_KCORE": 5, "LOCKDOWN_DEV_MEM": 6, "LOCKDOWN_BPF_READ_KERNEL": 7, "LOCKDOWN_BPF_WRITE_USER": 8,
           "LOCKDOWN_KPROBES": 9, "LOCKDOWN_HIBERNATION": 10, "LOCKDOWN_MSR": 11, "LOCKDOWN_PERF": 12, "LOCKDOWN_TRACEFS": 13}
KSTATE, LOCK, KLOG, KSEQ, EXEMPT, ARXCG = 30, 31, 32, 33, 34, 35
MARKED, SESSIONS, NONADMINS, ADMINS, SLICES = 40, 41, 42, 43, 44
MAPS = {"marked": MARKED, "sessions": SESSIONS, "nonadmins": NONADMINS, "admins": ADMINS, "slices": SLICES}
FDS = {"state": KSTATE, "lock": LOCK, "log": KLOG, "seq": KSEQ, "exempt": EXEMPT, "arxcg": ARXCG, **MAPS}
KOFF = {**IDENT, "arg": {"memdev": {"what": 0}}, "lockdown": REASONS, "loginuid": 0x700, "sessionid": 0x704,
        "start_boottime": IDENT["start"], "ctime_sec": 0x90, "ctime_nsec": 0x98, "ctime_nsec_w": 4}
ADMIN, OTHER, STRANGER = 1000, 1001, 1002        # quien administra, quien no, y una cuenta que aún no se sabe
SLICE = {ADMIN: 2100, OTHER: 2101, STRANGER: 2102}
WHO = {"administra": {"loginuid": ADMIN, "cg": USER_CG, "cg2": SLICE[ADMIN], "ses": 7},
       "no se sabe": {"loginuid": STRANGER, "cg": USER_CG, "cg2": SLICE[STRANGER], "ses": 9},
       "movida a un servicio": {"loginuid": ADMIN, "ses": 7},
       "en user.slice sin loginuid": {"cg": USER_CG, "cg2": SLICE[ADMIN]}}
NOBODY = {"loginuid": OTHER, "cg": USER_CG, "cg2": SLICE[OTHER], "ses": 8}
SERVICE: dict = {}


class Kernel(Run):
    def __init__(self, cg2=555, cg3=556, locked=True, until=0, own=None, exempt=0, policy=s.F_MEMDEV, kmem=True, **kw):
        kw.setdefault("state", (until, 1, USER_CG, m.BPF_F_ENFORCE | (m.BPF_F_KMEM if locked and kmem else 0), 0))
        if own is not None:
            kw["win"] = {own: until}
        super().__init__(**kw)
        self.up = {1: self.cg, 2: cg2, 3: cg3}
        lu, ses = own or (0, 0)
        self.tables.update({
            KSTATE: {b"\0" * 4: struct.pack("<Q", policy)}, KSEQ: {b"\0" * 4: b"\0" * 8},
            LOCK: {b"\0" * 4: struct.pack("<QQQQQ", int(locked), until, lu | ses << 32, until if own else 0, USER_CG)},
            NONADMINS: {struct.pack("<I", OTHER): b"\1\0\0\0"},
            ADMINS: {struct.pack("<I", ADMIN): struct.pack("<Q", SLICE[ADMIN])},
            SLICES: {struct.pack("<I", u): struct.pack("<Q", c) for u, c in SLICE.items()},
            EXEMPT: {struct.pack("<QIIQ", KEXEC[0], KEXEC[1], 0, 0): struct.pack("<Q", exempt)} if exempt else {}})
        self.sizes.update({KSTATE: (4, 8), LOCK: (4, s.LOCK_VALUE), KLOG: (8, k.VALUE), KSEQ: (4, 8), EXEMPT: (24, 8),
                           ARXCG: (8, 4), MARKED: (4, 4), SESSIONS: (8, 4), NONADMINS: (4, 4), ADMINS: (4, 8),
                           SLICES: (4, 8), LOADS: (8, m.LOADS_VALUE), ASKED: (8, 8), DENIED: (4, 8), IDS: (8, 4), PROCS: (16, 4)})

    def helper(self, n, r):
        return self.up[r[1]] if n == b.HELPER_ANCESTOR_CGROUP else super().helper(n, r)


def asked(reason, off=KOFF, fds=FDS, **kw):
    """(¿negado?, clase apuntada o None si no se apuntó) de quien pide `reason`."""
    ker = Kernel(**kw)
    rc = ker.ask(REASONS[reason], 0).run(k.program("memdev", off, fds))
    got = ker.tables.get(KLOG) or {}
    if not got:
        return rc != 0, None
    ev = k.decode(*next(iter(got.items())))
    assert ev["denied"] == (rc != 0)
    return rc != 0, ev["class"]


READS = ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM", "LOCKDOWN_BPF_READ_KERNEL", "LOCKDOWN_BPF_WRITE_USER", "LOCKDOWN_KPROBES",
         "LOCKDOWN_TRACEFS")


class Reading(unittest.TestCase):
    def test_every_session_needs_the_window(self):
        for reason in READS:
            for name, who in WHO.items():
                with self.subTest(reason=reason, who=name):
                    self.assertTrue(asked(reason, **who)[0])
            self.assertEqual(asked(reason, **NOBODY), (True, "nonadmin"))

    def test_without_self_protection_it_is_only_recorded(self):
        for reason in READS[:3]:
            self.assertEqual(asked(reason, locked=False, **WHO["administra"]), (False, "admin"))
            self.assertEqual(asked(reason, locked=False, **NOBODY), (True, "nonadmin"))
        for reason in READS[4:]:
            self.assertEqual(asked(reason, locked=False, **WHO["administra"]), (False, None))

    def test_a_service_stays_as_it_was(self):
        for locked in (True, False):
            self.assertEqual(asked("LOCKDOWN_BPF_READ_KERNEL", locked=locked, **SERVICE), (False, "service"))
            self.assertEqual(asked("LOCKDOWN_DEV_MEM", locked=locked, **SERVICE), (False, "service"))
            self.assertEqual(asked("LOCKDOWN_KCORE", locked=locked, **SERVICE), (True, "service"))
            self.assertEqual(asked("LOCKDOWN_BPF_READ_KERNEL", locked=locked, exempt=s.X_BPFREAD, **SERVICE), (False, None))
            for reason in ("LOCKDOWN_KPROBES", "LOCKDOWN_TRACEFS"):              # con ella puesta, además se apunta
                self.assertEqual(asked(reason, locked=locked, **SERVICE), (False, "service" if locked else None))

    def test_a_known_tool_is_known_only_for_a_service(self):
        for reason, bit in (("LOCKDOWN_KCORE", s.X_KCORE), ("LOCKDOWN_DEV_MEM", s.X_DEVMEM),
                            ("LOCKDOWN_BPF_READ_KERNEL", s.X_BPFREAD)):
            self.assertEqual(asked(reason, exempt=bit, **WHO["administra"]), (True, "admin"))
            self.assertEqual(asked(reason, exempt=bit, locked=False, **WHO["administra"]), (False, None))
            self.assertEqual(asked(reason, exempt=bit, **SERVICE), (False, None))

    def test_its_own_window(self):
        for reason in READS:
            for who in (WHO["administra"], WHO["movida a un servicio"]):
                self.assertFalse(asked(reason, until=NOW + 1, own=(ADMIN, 7), **who)[0])
            self.assertTrue(asked(reason, until=NOW, own=(ADMIN, 7), **WHO["administra"])[0], "acabada")
            self.assertTrue(asked(reason, until=NOW + 1, own=(ADMIN, 6), **WHO["administra"])[0], "de otra sesión")
            self.assertTrue(asked(reason, until=NOW + 1, own=(OTHER, 7), **WHO["administra"])[0], "de otra cuenta")
            later = {**WHO["administra"], "ses": 9}
            self.assertTrue(asked(reason, until=NOW + 1, own=(ADMIN, 7), **later)[0], "otra sesión de la misma cuenta")
            self.assertFalse(asked(reason, until=NOW + 1, own=(ADMIN, 9), **later)[0])
            self.assertTrue(asked(reason, until=NOW + 1, **WHO["administra"])[0], "abierta fuera de una sesión")
        self.assertEqual(asked("LOCKDOWN_KCORE", until=NOW + 1, own=(ADMIN, 7), **WHO["administra"]), (False, "admin"))

    def test_what_does_not_read_memory_stays_recorded(self):
        self.assertEqual(asked("LOCKDOWN_MSR", **WHO["administra"]), (False, "admin"))
        self.assertEqual(asked("LOCKDOWN_PERF", **WHO["administra"]), (False, None))

    def test_a_kernel_without_the_session_keeps_what_it_had(self):
        off = {**KOFF, "sessionid": None}
        self.assertEqual(asked("LOCKDOWN_KCORE", off=off, **WHO["administra"]), (False, "admin"))
        self.assertEqual(asked("LOCKDOWN_KCORE", off=off, **SERVICE), (True, "service"))


class Hibernating(unittest.TestCase):
    def test_nobody_without_a_window(self):
        for who in (SERVICE, WHO["administra"], NOBODY):
            self.assertTrue(asked("LOCKDOWN_HIBERNATION", **who)[0])
            self.assertEqual(asked("LOCKDOWN_HIBERNATION", locked=False, **who), (False, None))

    def test_with_any_window(self):
        """Hiberna systemd-sleep, un servicio, por encargo de la sesión que la abrió."""
        for own in ((ADMIN, 7), None):
            self.assertEqual(asked("LOCKDOWN_HIBERNATION", until=NOW + 1, own=own, **SERVICE), (False, None))
            self.assertTrue(asked("LOCKDOWN_HIBERNATION", until=NOW, own=own, **SERVICE)[0])

    def test_a_server_that_hibernates_by_itself(self):
        for who in (SERVICE, WHO["administra"], NOBODY):
            self.assertEqual(asked("LOCKDOWN_HIBERNATION", locked=1 | s.LOCK_HIBERNATES, **who), (False, None))
        self.assertTrue(asked("LOCKDOWN_KCORE", locked=1 | s.LOCK_HIBERNATES, **WHO["administra"])[0])


LOADS, DENIED, IDS, PROCS = 50, 51, 52, 53
BOFF = {**OFF, "arg": {"bpf": 0, "attr": 1}, "group_leader": IDENT["group_leader"], "start": IDENT["start"]}


def program():
    return m.bpf_program(BOFF, IDS, PROCS, DENIED, 3, MAPS, LOADS, 6, None, 7)


def load(prog_type, **kw):
    """(¿negada?, decisión) de una carga de ese tipo de programa."""
    ker = Kernel(**kw)
    ker.put(0xA000, 4, prog_type)
    ker.put(0xA004, 4, 12)
    ker.ask(m.BPF_PROG_LOAD, 0).ask(0xA000, 1)
    rc = ker.run(program())
    (v,) = ker.tables[LOADS].values()
    return rc != 0, m.LOAD_DECIDED[struct.unpack_from("<Q", v, 48)[0]]


KPROBE, XDP, TC, CGROUP_SKB, TRACING = 2, 6, 3, 8, 26


class Loading(unittest.TestCase):
    def test_what_follows_kernel_pointers_needs_the_window(self):
        for t in m.KMEM_TYPES:
            for name, who in WHO.items():
                with self.subTest(type=t, who=name):
                    self.assertEqual(load(t, **who), (True, "locked"))
        self.assertEqual(load(KPROBE, **NOBODY), (True, "denied"))

    def test_the_network_ones_do_not(self):
        for t in (XDP, TC, CGROUP_SKB, 1, 9, 14, 30):
            self.assertEqual(load(t, **WHO["administra"]), (False, "admin"))
            self.assertEqual(load(t, **NOBODY), (True, "denied"))

    def test_services_and_no_self_protection_as_before(self):
        for t in (KPROBE, TRACING, XDP):
            self.assertEqual(load(t, **SERVICE), (False, "allowed"))
            self.assertEqual(load(t, locked=False, **WHO["administra"]), (False, "admin"))
            self.assertEqual(load(t, locked=False, **WHO["no se sabe"]), (False, "unknown"))

    def test_its_own_window(self):
        self.assertEqual(load(KPROBE, until=NOW + 1, own=(ADMIN, 7), **WHO["administra"]), (False, "window"))
        self.assertEqual(load(KPROBE, until=NOW + 1, own=(ADMIN, 6), **WHO["administra"]), (True, "locked"))


    def test_what_was_refused_stays_told(self):
        """Un proceso que pide un kprobe y después carga otra cosa que sí puede: se siguen diciendo las dos."""
        for order in ((KPROBE, XDP), (XDP, KPROBE), (XDP, KPROBE, XDP, TC), (KPROBE, TRACING)):
            ker = Kernel(**WHO["administra"])
            for t in order:
                ker.put(0xA000, 4, t)
                ker.put(0xA004, 4, 12)
                ker.ask(m.BPF_PROG_LOAD, 0).ask(0xA000, 1).run(program())
            got = {m.LOAD_DECIDED[struct.unpack_from("<I", key, 4)[0]]: (struct.unpack_from("<Q", v)[0], struct.unpack_from("<I", v, 40)[0])
                   for key, v in ker.tables[LOADS].items()}
            refused = [t for t in order if t in m.KMEM_TYPES]
            free = [t for t in order if t not in m.KMEM_TYPES]
            self.assertEqual(got, {"locked": (len(refused), refused[-1]), **({"admin": (len(free), free[-1])} if free else {})})


ASKED = 57
BY_ATTR, BY_THREAD = {"arg": 0, "asks": False, "asked_fd": None}, {"arg": 0, "asks": True, "asked_fd": ASKED}


def granted(prog_type, how=BY_ATTR, noted=True, homes=None, **kw):
    """Lo mismo, en el gancho al que el núcleo llega con la carga ya concedida (bpfgrant)."""
    ker = Kernel(**kw)
    if how["asks"]:
        ker.tables[ASKED] = {struct.pack("<II", 77, 77): struct.pack("<II", prog_type, 12)} if noted else {}
        ker.ask(0xB000, 0)
    else:
        ker.put(0xA000, 4, prog_type)
        ker.put(0xA004, 4, 12)
        ker.ask(0xA000, 0)
    rc = ker.run(bpfgrant.program(BOFF, how, 3, MAPS, LOADS, 6, 7, homes, PROCS))
    (v,) = ker.tables[LOADS].values()
    return rc != 0, m.LOAD_DECIDED[struct.unpack_from("<Q", v, 48)[0]]


class Granted(unittest.TestCase):
    def test_the_same_rule_where_the_kernel_has_granted_it(self):
        for how in (BY_ATTR, BY_THREAD):
            for t in (*m.KMEM_TYPES, XDP, TC, CGROUP_SKB):
                for name, who in {**WHO, "nadie": NOBODY, "servicio": SERVICE}.items():
                    for locked in (True, False):
                        with self.subTest(how=how, type=t, who=name, locked=locked):
                            self.assertEqual(granted(t, how, locked=locked, **who), load(t, locked=locked, **who))
            self.assertEqual(granted(KPROBE, how, until=NOW + 1, own=(ADMIN, 7), **WHO["administra"]), (False, "window"))
            self.assertEqual(granted(KPROBE, how, until=NOW + 1, own=(ADMIN, 6), **WHO["administra"]), (True, "locked"))

    def test_without_the_type_it_counts_as_one_that_reads_memory(self):
        self.assertEqual(granted(XDP, BY_THREAD, noted=False, **WHO["administra"]), (True, "locked"))
        self.assertEqual(granted(XDP, BY_THREAD, noted=False, locked=False, **WHO["administra"]), (False, "admin"))
        self.assertEqual(granted(XDP, BY_THREAD, noted=False, **SERVICE), (False, "allowed"))


HOLD, WALK, TOOLS = 54, 55, 56
BPFTOOL, COPY = (31, 5, 0), (32, 5, 0)                 # inodo, dispositivo y generación: el de su paquete, y otro
NEXT = {m.OBJ_PROG: 11, m.OBJ_MAP: 12, m.OBJ_LINK: 31}
BY_ID = {m.OBJ_PROG: m.BPF_PROG_GET_FD_BY_ID, m.OBJ_MAP: m.BPF_MAP_GET_FD_BY_ID, m.OBJ_LINK: m.BPF_LINK_GET_FD_BY_ID}
SELF = struct.pack("<I", 77)


class Asking(unittest.TestCase):
    """Los objetos BPF de Arx, pedidos por su id."""

    def setUp(self):
        self.start(BPFTOOL)

    def start(self, exe):
        self.ker = Kernel(exe=exe, **WHO["administra"])
        self.ker.sizes.update({HOLD: (4, 8), WALK: (4, 8), TOOLS: (16, 4)})
        self.ker.tables[TOOLS] = {b.file_key(BPFTOOL[1], BPFTOOL[0], BPFTOOL[2]): b"\1\0\0\0"}
        self.ker.tables[IDS] = {struct.pack("<II", cls, i): b"\1\0\0\0" for cls in BY_ID for i in (5, 6)}
        self.ker.tables[PROCS] = {}

    def bpf(self, cmd, value):
        self.ker.put(0xA000, 4, value)
        self.ker.ask(cmd, 0).ask(0xA000, 1)
        return self.ker.run(m.bpf_program(BOFF, IDS, PROCS, DENIED, 3, MAPS, LOADS, 6, HOLD, 7, WALK, tools_fd=TOOLS))

    def counted(self):
        n = struct.unpack("<Q", self.ker.tables.get(DENIED, {}).get(SELF, b"\0" * 8))[0]
        return n & 0xFFFFFFFF, n >> 32

    def test_the_list_goes_on_past_them(self):
        """Lo que hacen bpftool y perf: el siguiente, su descriptor, y si no existe, otra vez el siguiente."""
        for i, cls in enumerate(BY_ID, 1):
            seen, cur = [], 0
            for nxt in (3, 5, 6, 9):
                self.assertEqual(self.bpf(NEXT[cls], cur), 0)
                rc, cur = self.bpf(BY_ID[cls], nxt), nxt
                self.assertIn(rc, (0, -errno.ENOENT))
                seen += [nxt] if rc == 0 else []
            self.assertEqual(seen, [3, 9])
            self.assertEqual(self.counted(), (0, 2 * i))

    def test_only_a_packaged_tool_is_listing(self):
        """Otro programa que pide el siguiente antes de cada uno: cada petición cuenta."""
        self.start(COPY)
        for i, cls in enumerate(BY_ID, 1):
            self.bpf(NEXT[cls], 4)
            self.assertEqual(self.bpf(BY_ID[cls], 5), -errno.ENOENT)
            self.assertEqual(self.counted(), (i, 0))

    def test_one_asked_for_alone_is_told_apart(self):
        for n, cls in enumerate(BY_ID, 1):
            self.assertEqual(self.bpf(BY_ID[cls], 5), -errno.ENOENT)
            self.assertEqual(self.counted(), (n, 0))

    def test_each_next_is_good_for_one(self):
        self.bpf(NEXT[m.OBJ_MAP], 0)
        self.bpf(BY_ID[m.OBJ_MAP], 5)
        self.assertEqual(self.counted(), (0, 1))
        self.bpf(BY_ID[m.OBJ_MAP], 5)
        self.assertEqual(self.counted(), (1, 1))
        self.bpf(BY_ID[m.OBJ_MAP], 6)
        self.assertEqual(self.counted(), (2, 1))
        self.bpf(NEXT[m.OBJ_MAP], 5)
        self.bpf(BY_ID[m.OBJ_MAP], 5)
        self.assertEqual(self.counted(), (3, 1), "el siguiente a 5 no es 5")
        self.bpf(NEXT[m.OBJ_PROG], 0)
        self.bpf(BY_ID[m.OBJ_MAP], 5)
        self.assertEqual(self.counted(), (4, 1), "de otra clase")

    def test_arx_gets_its_own(self):
        self.ker.tables[PROCS] = {b.ident_key(77, START): b"\1\0\0\0"}
        for cls in BY_ID:
            self.assertEqual(self.bpf(BY_ID[cls], 5), 0)
        self.assertEqual(self.counted(), (0, 0))
        self.ker.tables[PROCS] = {b.ident_key(77, START + 1): b"\1\0\0\0"}         # el número de Arx, y otro proceso
        self.assertEqual(self.bpf(BY_ID[m.OBJ_MAP], 5), -errno.ENOENT)

    def test_while_arx_creates_maps(self):
        """Aún no se sabe de quién es: no se dice que no existe."""
        self.ker.tables[IDS][struct.pack("<II", m.OBJ_MAP, 0)] = b"\1\0\0\0"
        self.assertEqual(self.bpf(BY_ID[m.OBJ_MAP], 9), -errno.EPERM)
        self.assertEqual(self.ker.tables[HOLD][SELF], struct.pack("<II", 9, 1))
        self.bpf(NEXT[m.OBJ_MAP], 6)
        self.assertEqual(self.bpf(BY_ID[m.OBJ_MAP], 9), -errno.EPERM)
        self.assertEqual(self.ker.tables[HOLD][SELF], struct.pack("<II", 9, 2))
        self.assertEqual(self.bpf(BY_ID[m.OBJ_MAP], 5), -errno.ENOENT, "este sí se sabe")
        self.assertEqual(self.bpf(BY_ID[m.OBJ_PROG], 9), 0)

    def test_what_is_said(self):
        mg = m.ModGuard.__new__(m.ModGuard)
        mg.log_fd, mg.denied_fd, mg.hold_fd, mg.seen_denied = LOADS, DENIED, HOLD, {}
        mg.bpf_loads = mg.requests_on = False
        mg.ids = {(m.OBJ_MAP, 5)}
        store = {DENIED: {SELF: struct.pack("<Q", 2 | 60 << 32), struct.pack("<I", 78): struct.pack("<Q", 7 << 32)},
                 HOLD: {SELF: struct.pack("<II", 5, 1), struct.pack("<I", 78): struct.pack("<II", 5, 2)}, LOADS: {}}
        with mock.patch.object(b, "map_items", lambda fd, ks, vs, limit=0: dict(store[fd])), \
                mock.patch.object(b, "map_delete", lambda fd, k: store[fd].pop(k, None) is not None):
            got = mg.attempts()
            held = mg.hold_attempts()
        self.assertEqual([(a["pid"], a["decision"], a["n"]) for a in got],
                         [(77, "denied", 2), (77, "listed", 60), (78, "listed", 7)])
        self.assertEqual([(a["pid"], a["decision"], a["n"]) for a in held], [(77, "denied", 1), (78, "listed", 1)])
        fs = m.findings([{**a, "action": "kernel_code", "exe": "/usr/sbin/bpftool"} for a in got])
        self.assertEqual([f["sev"] for f in fs], ["crit", "info", "info"])
        self.assertIn("los de Arx no salen (60 vez/veces)", fs[1]["detail"])
        self.assertNotEqual(fs[0]["fp_key"], fs[1]["fp_key"])


class Told(unittest.TestCase):
    def memdev(self, reason, cls, denied=True, **kw):
        e = {"hook": "memdev", "reason": reason, "denied": denied, "pid": 4242, "exe": "/usr/bin/x", **kw}
        f, = s.findings_for(e, {}, "x (pid 4242, uid 0)", "ana", "el núcleo lo impidió", cls)
        return f

    def test_the_order_to_open_it(self):
        for reason in READS:
            f = self.memdev(reason, "admin", locked=True)
            self.assertEqual((f["sev"], f["kind"]), ("med", "memory_access"))
            self.assertIn("sudo arx protect modules unlock --minutes 10", f["why"])
        self.assertEqual(self.memdev("LOCKDOWN_KCORE", "nonadmin", locked=True)["sev"], "crit")
        self.assertNotIn("unlock", self.memdev("LOCKDOWN_KCORE", "nonadmin", locked=True)["why"])
        self.assertEqual(self.memdev("LOCKDOWN_KCORE", "admin", denied=False)["sev"], "info")
        self.assertEqual(self.memdev("LOCKDOWN_MSR", "admin", denied=False)["sev"], "info")
        self.assertEqual(self.memdev("LOCKDOWN_MSR", "service", denied=False)["sev"], "med")
        self.assertIn("kprobe", self.memdev("LOCKDOWN_KPROBES", "admin", locked=True)["detail"])
        self.assertIn("tracefs", self.memdev("LOCKDOWN_TRACEFS", "admin", locked=True)["detail"])

    def test_hibernating(self):
        for cls, sev in (("service", "info"), ("admin", "info"), ("nonadmin", "med")):
            f = self.memdev("LOCKDOWN_HIBERNATION", cls, locked=True)
            self.assertEqual(f["sev"], sev)
            self.assertIn("unlock --minutes 10  y luego systemctl hibernate", f["why"])

    def test_who_asks_to_hibernate_is_not_stopped(self):
        """Lo negado se queda en negado: systemd-logind lo pregunta para cualquiera, y parado no abre sesiones."""
        ev = {"hook": "memdev", "pid": 3999902, "denied": True, "locked": True, "class": "service", "mode": "full",
              "exe": "/usr/lib/systemd/systemd-logind", "comm": "systemd-logind", "birth_ns": 0}
        for cls in ("service", "nonadmin", "admin", "unknown"):
            self.assertFalse(k.should_stop({**ev, "class": cls, "reason": "LOCKDOWN_HIBERNATION"}), cls)
        for reason in ("LOCKDOWN_KCORE", "LOCKDOWN_DEV_MEM"):       # lo que lee la memoria, como siempre
            self.assertTrue(k.should_stop({**ev, "reason": reason}), reason)
        with mock.patch.object(k, "_birth", return_value=7), \
                mock.patch.object(k, "_exe", return_value=ev["exe"]), \
                mock.patch.object(k, "_comm", return_value=ev["comm"]), \
                mock.patch.object(k, "_arx", return_value=False), \
                mock.patch("arx.modules.procsig.send", return_value=True) as send:
            self.assertNotIn("stopped", k.act({**ev, "reason": "LOCKDOWN_HIBERNATION"}))
            send.assert_not_called()
            self.assertTrue(k.act({**ev, "reason": "LOCKDOWN_KCORE"})["stopped"])

    def test_a_program(self):
        def told(**kw):
            with mock.patch("arx.modules.kcover.inspect_bpf_soon"):
                f, = m.findings([{"action": "kernel_code", "kind": "bpf_load", "decision": "locked", "class": "session",
                                  "pid": 9, "uid": 0, "comm": "bpftrace", "exe": "/usr/bin/bpftrace", "prog_type": KPROBE,
                                  "insns": 12, "loginuid": ADMIN, "user": "ana", **kw}])
            return f
        f = told()
        self.assertEqual((f["sev"], f["kind"]), ("med", "bpf_load"))
        for word in ("bpftrace", "kprobe", "ana"):
            self.assertIn(word, f["detail"])
        self.assertIn("sudo arx protect modules unlock --minutes 10", f["why"])
        self.assertEqual(told(exe="/usr/sbin/bpftool", prog_type=TRACING)["sev"], "info")
        self.assertEqual(told(exe="/usr/sbin/bpftool", prog_type=KPROBE)["sev"], "med")


class TheGate(_Gate):
    def cover(self):
        put = []
        c = types.SimpleNamespace(lock_fd=LOCK, lock_put=None, loaded={"memdev": True}, own_fds=lambda: [], prog_ids=set())
        c.set_lock = lambda *a, **kw: put.append(a) or k.KernelCover.set_lock(c, *a, **kw)
        return c, put

    def test_the_lock_follows_self_protection_and_the_window(self):
        self.start()
        c, put = self.cover()
        self.k.kc = c
        self.addCleanup(setattr, self.k, "kc", None)
        self.k._core().base = {"modules": [], "hibernate": "", "at": 1}
        wrote = []
        with mock.patch.object(b, "map_update", lambda fd, key, v: wrote.append(struct.unpack("<QQQQQ", v))), \
                mock.patch.object(m, "user_slice_id", lambda: USER_CG):
            self.k._sync_memlock()
            self.assertEqual(wrote, [(int(self.k.memlock()), 0, 0, 0, USER_CG)])
            self.assertTrue(self.k.memlock())
            self.k._sync_memlock()
            self.assertEqual(len(wrote), 1, "lo mismo no se reescribe")
            self.k.mod_unlocked_until, self.k.mod_window = time.time() + 60, {"loginuid": ADMIN, "ses": 7}
            self.k._sync_memlock()
            on, whole, who, until, _cg = wrote[-1]
            self.assertEqual((on, who, until), (1, ADMIN | 7 << 32, whole))
            self.assertAlmostEqual((until - time.monotonic_ns()) / 1e9, 60, delta=5)
            self.k._sync_memlock()
            self.assertEqual(len(wrote), 2)
            self.k.mod_window = {"loginuid": UNSET, "ses": UNSET}            # abierta fuera de una sesión
            self.k._sync_memlock()
            self.assertEqual(wrote[-1][2:4], (0, 0))
            self.assertGreater(wrote[-1][1], 0)
            self.k._core().base["hibernate"] = "used"
            self.k._sync_memlock()
            self.assertEqual(wrote[-1][0], 1 | s.LOCK_HIBERNATES)
            with mock.patch.object(self.k, "cfg", {**self.k.cfg, "kernel": {"guard": "observe"}}):
                self.assertFalse(self.k.memlock())

    def test_the_window_closes_when_the_server_wakes(self):
        self.start()
        self.k.mod_unlocked_until, self.k.mod_window = time.time() + 600, {"loginuid": ADMIN, "ses": 7}
        with mock.patch.object(selfprotect, "_suspended", lambda: 10.0):
            self.k._window_resumed()
            self.assertGreater(self.k.mod_unlocked_until, time.time())
        with mock.patch.object(selfprotect, "_suspended", lambda: 10.5):
            self.k._window_resumed()
            self.assertGreater(self.k.mod_unlocked_until, time.time())
        with mock.patch.object(selfprotect, "_suspended", lambda: 95.5):
            self.k._window_resumed()
        self.assertLessEqual(self.k.mod_unlocked_until, time.time())
        self.assertIsNone(self.k.mod_window)
        e = [e for e in self.k.events if e["action"] == "self_modules_resumed"]
        self.assertEqual([x["slept"] for x in e], [85])

    def test_every_pass_gives_both_programs_the_same_window(self):
        """El repaso del guardián de módulos: cierra la ventana si el servidor durmió, y da lo mismo a kshield y a
        modguard."""
        self.start()
        c, put = self.cover()
        self.k.kc, self.k.mg = c, mock.Mock(own_fds=lambda: [], prog_ids=set())
        self.addCleanup(setattr, self.k, "kc", None)
        self.addCleanup(setattr, self.k, "mg", None)
        self.k.mod_unlocked_until, self.k.mod_window = time.time() + 600, {"loginuid": ADMIN, "ses": 7}
        with mock.patch.object(b, "map_update"), mock.patch.object(m, "user_slice_id", lambda: USER_CG), \
                mock.patch.object(selfprotect, "arx_procs", lambda: {}), \
                mock.patch.object(selfprotect, "_publish_ids", lambda ids: None):
            with mock.patch.object(selfprotect, "_suspended", lambda: 1.0):
                self.k._window_resumed()
                self.k._sync_modules()
            self.assertTrue(self.k.mg.set.call_args.kwargs["kmem"])
            self.assertEqual(self.k.mg.set.call_args.kwargs["session"], (ADMIN, 7))
            self.assertEqual((put[-1][0], put[-1][2]), (True, (ADMIN, 7)))
            self.assertGreater(put[-1][1], 0)
            with mock.patch.object(selfprotect, "_suspended", lambda: 60.0):
                self.k._window_resumed()
                self.k._sync_modules()
            self.assertEqual(self.k.mg.set.call_args.args[2], 0)
            self.assertEqual(put[-1][1:3], (0, None))
        f, = selfprotect.findings([e for e in self.k.events if e["action"] == "self_modules_resumed"])
        self.assertEqual((f["sev"], f["kind"]), ("info", "self_unlocked"))
        self.assertIn("durmió 59 s", f["detail"])

    def test_what_was_refused_for_the_window_says_so(self):
        ker = Kernel(**WHO["administra"])
        ker.ask(REASONS["LOCKDOWN_KCORE"], 0).run(k.program("memdev", KOFF, FDS))
        c = k.KernelCover.__new__(k.KernelCover)
        c.log_fd, c.userns_fd, c.modes, c.shield, c.off = KLOG, 99, {}, None, KOFF
        for put, locked in ((None, False), ((0, 0, 0, 0, 0), False), ((1, 0, 0, 0, 0), True)):
            c.lock_put = put
            with mock.patch.object(b, "map_items", lambda fd, *a, **kw: dict(ker.tables[KLOG]) if fd == KLOG else {}), \
                    mock.patch.object(b, "map_delete", lambda *a: None):
                e, = c.drain()
            self.assertEqual((e["reason"], e["denied"], bool(e.get("locked"))), ("LOCKDOWN_KCORE", True, locked))

    def test_what_the_state_says(self):
        g = m.ModGuard.__new__(m.ModGuard)
        g.state_fd, g.win_fd, g.windows, g.bpf_loads = 1, 2, {}, True
        with mock.patch.object(b, "map_update") as up:
            g.set(True, USER_CG, 0, now=1.0, kmem=True)
            self.assertTrue(g.kmem_all)
            self.assertEqual(struct.unpack("<QQQQQ", up.call_args.args[2])[3], m.BPF_F_ENFORCE | m.BPF_F_KMEM)
            g.bpf_loads = False
            self.assertFalse(g.kmem_all)
            g.bpf_loads = True
            for enforce, kmem in ((True, False), (False, True)):
                g.set(enforce, USER_CG, 0, now=9.0, kmem=kmem)
                self.assertFalse(g.kmem_all)

    def test_arx_scan_leaves_tracefs_to_the_guard(self):
        got = []
        for locked in (True, False):
            with mock.patch.object(selfprotect, "ask_gate", lambda *_a, **_k: {"memlock": {"on": locked, "memory": locked}}), \
                    mock.patch.object(rootcheck, "check_hooks", lambda enabled=None: got.append(enabled) or []), \
                    mock.patch.object(rootcheck, "check_processes", lambda: []), \
                    mock.patch.object(rootcheck, "check_bpf", lambda: []), \
                    mock.patch.object(rootcheck, "check_ports", lambda udp: []):
                self.assertEqual([f["kind"] for f in triage.rootkits(guard_up=False)],
                                 ["rootkit_hooks_guard"] if locked else [])
        self.assertEqual(got, ["", None])

    def test_doctor_and_status_say_it(self):
        st = {"kcover": ["memdev"], "memlock": {"on": True, "bpf": True, "memory": True}}
        with mock.patch.object(selfprotect, "ask_gate", lambda *_a, **_k: st), \
                mock.patch("arx.modules.kcover.shield_report", lambda _st: {"loaded": 9}), \
                mock.patch("arx.modules.kcover.shield_parts", lambda _r: []):
            self.assertIn("leer la memoria del núcleo e hibernar piden una ventana", doctor.check_kshield({})["detail"])
            st["memlock"]["memory"] = False
            self.assertNotIn("hibernar", doctor.check_kshield({})["detail"])


if __name__ == "__main__":
    unittest.main()
