"""0.1.2 · auditmute: las reglas de auditoría de otros, y si callan algo de lo que Arx lee.
Corre con:  python3 scripts/run_tests.py
"""
import base64
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import auditmute as am, auditnl, auditwake, baseline, guard, sensors  # noqa: E402

EQ, NE, LT, GT, LE, GE = 0x40000000, 0x30000000, 0x10000000, 0x20000000, 0x50000000, 0x60000000
ALWAYS, NEVER = auditnl.AUDIT_ALWAYS, auditnl.AUDIT_NEVER
B64, B32 = am.X86_64, am.I386
OPENAT, ADJTIMEX, PTRACE, CHMOD = 257, 159, 101, 90


def raw(which: int, action: int, fields=(), calls=None) -> bytes:
    """struct audit_rule_data. `fields`: (campo, operador, número o texto); `calls`: None, todas."""
    fields = list(fields)
    n = auditnl.AUDIT_MAX_FIELDS
    words = [0xFFFFFFFF if calls is None else sum(1 << (c % 32) for c in calls if c // 32 == i) for i in range(auditnl.AUDIT_BITMASK_SIZE)]
    text = "".join(v for _f, _o, v in fields if isinstance(v, str)).encode()

    def pad(xs):
        return [*xs, *[0] * (n - len(xs))]
    return struct.pack("=III", which, action, len(fields)) + struct.pack(f"={auditnl.AUDIT_BITMASK_SIZE}I", *words) + \
        struct.pack(f"={n}I", *pad([f for f, _o, _v in fields])) + \
        struct.pack(f"={n}I", *pad([len(v.encode()) if isinstance(v, str) else v & 0xFFFFFFFF for _f, _o, v in fields])) + \
        struct.pack(f"={n}I", *pad([o for _f, o, _v in fields])) + struct.pack("=I", len(text)) + text


def rules(*raws) -> list[dict]:
    return auditnl.parse_rules(b"".join(auditnl._msg(auditnl.AUDIT_LIST_RULES, r) + b"\0" * (-len(r) % 4) for r in raws))


def key(k="arx_x"):
    return (am.F_KEY, EQ, k)


WATCH = raw(am.EXIT, ALWAYS, [(am.F_WATCH, EQ, "/etc/passwd"), (am.F_PERM, EQ, 10), key("arx_ident")])
TREE = raw(am.EXIT, ALWAYS, [(am.F_DIR, EQ, "/etc/cron.d"), (am.F_PERM, EQ, 10), key("arx_cfg")])
DENIED = raw(am.EXIT, ALWAYS, [(am.F_ARCH, EQ, B64), (am.F_WATCH, EQ, "/etc/shadow"), (104, EQ, 0), key("arx_denied")], [OPENAT])
TRACE = raw(am.EXIT, ALWAYS, [(am.F_ARCH, EQ, B64), (200, EQ, 16), key("arx_ptrace")], [PTRACE])
TRACE32 = raw(am.EXIT, ALWAYS, [(am.F_ARCH, EQ, B32), (200, EQ, 16), key("arx_ptrace")], [26])
OURS = (WATCH, TREE, DENIED, TRACE, TRACE32)


def never(*fields, calls=None, which=am.EXIT) -> bytes:
    return raw(which, NEVER, fields, calls)


class Weigh(unittest.TestCase):
    def sev(self, rule, *after, before=()):
        got = am.weigh(rules(*before, rule, *(after or OURS)), B64)
        self.assertEqual(len(got), 1, got)
        return next(iter(got.values()))

    def test_what_goes_before_arx_s_rules(self):
        auid = (9, EQ, 1000)
        for rule, want in ((never(auid), "high"), (never((am.F_ARCH, EQ, B64), auid), "high"), (never(auid, calls=[OPENAT]), "high"),
                           (never(auid, calls=[PTRACE]), "high"), (never((112, EQ, "/usr/bin/x")), "high"),
                           # lo que no comparte ninguna llamada con ellas
                           (never((am.F_ARCH, EQ, B64), (9, EQ, -1), (1, EQ, 105), calls=[ADJTIMEX]), "low"),
                           (never((am.F_ARCH, EQ, B32), (1, EQ, 105), calls=[124]), "low"),
                           (never((am.F_ARCH, EQ, B64), calls=[26]), "low"),            # 26 es ptrace solo en 32 bits
                           (never((am.F_ARCH, EQ, B32), calls=[26]), "high"), (never((am.F_ARCH, EQ, B32), calls=[5]), "high")):
            with self.subTest(am.describe(rules(rule)[0])):
                self.assertEqual(self.sev(rule), want)

    def test_after_them_it_hides_nothing_of_arx(self):
        everything = never((9, EQ, 1000))
        self.assertEqual(self.sev(everything, raw(am.EXIT, ALWAYS, [key("otra")]), before=OURS), "low")
        self.assertEqual(self.sev(everything, TRACE, before=(WATCH,)), "high")
        self.assertEqual(self.sev(everything, raw(am.TASK, ALWAYS, [key()])), "low")     # otra lista

    def test_one_of_a_place_counts_where_arx_looks(self):
        place = [(never((am.F_DIR, EQ, "/var/lib/docker")), (WATCH, DENIED), "low"), (never((am.F_DIR, EQ, "/etc")), (WATCH,), "high"),
                 (never((am.F_WATCH, EQ, "/etc/passwd")), (WATCH, TRACE), "high"), (never((am.F_DIR, EQ, "/etc/pass")), (WATCH,), "low"),
                 (never((am.F_DIR, EQ, "/etc/cron.d/x")), (TREE,), "med"), (never((am.F_DIR, EQ, "/")), (WATCH,), "high"),
                 (never((am.F_DIR, EQ, "/srv")), (raw(am.EXIT, ALWAYS, [key("arx_privbit")], [CHMOD]),), "med")]
        for rule, after, want in place:
            with self.subTest(am.describe(rules(rule)[0])):
                self.assertEqual(self.sev(rule, *after), want)

    def test_the_other_lists(self):
        def kinds(*fields, action=ALWAYS):
            return raw(am.EXCLUDE, action, fields)

        def typ(op, n):
            return (am.F_MSGTYPE, op, n)
        for rule, want in ((never(which=am.TASK), "high"), (never((1, EQ, 33), which=am.TASK), "high"), (never((15, EQ, "crond_t"), which=0), "low"),
                           (never((1, EQ, 33), which=7), "low"), (never((am.F_FSTYPE, EQ, 0x01021994), which=am.FILESYSTEM), "high"),
                           (never((am.F_FSTYPE, EQ, 0x74726163), which=am.FILESYSTEM), "low"),
                           (never((am.F_FSTYPE, EQ, 0x64626720), which=am.FILESYSTEM), "low"),
                           (kinds(typ(EQ, 1300)), "high"), (kinds(typ(EQ, 1302), action=NEVER), "high"), (kinds((9, EQ, 1000)), "high"),
                           (kinds(typ(GE, 1300), typ(LE, 1399)), "high"), (kinds(typ(GT, 1305), typ(LT, 1308)), "med"),
                           (kinds(typ(NE, 1309)), "high"), (kinds(typ(EQ, 1307)), "med"), (kinds(typ(EQ, 1327)), "med"),
                           (kinds(typ(EQ, 2404)), "low"), (kinds(typ(GE, 1328)), "low"), (kinds(typ(LT, 1300)), "low")):
            with self.subTest(am.describe(rules(rule)[0])):
                self.assertEqual(self.sev(rule), want)

    def test_what_keeps_nothing_out(self):
        self.assertEqual(am.weigh(rules(*OURS, raw(am.EXIT, ALWAYS, [key("otra")]), never(key("arx-lltrial")))), {})

    def test_the_same_one_twice_is_one(self):
        rule = never((9, EQ, 1000))
        self.assertEqual(list(am.weigh(rules(rule, WATCH, rule), B64).values()), ["high"])

    def test_as_auditctl_writes_them(self):
        for rule, text in ((never((am.F_ARCH, EQ, B64), (9, EQ, -1), (1, NE, 105), calls=[159, 160, 161, 227]),
                            "-a never,exit -F arch=b64 -S 159-161,227 -F auid=-1 -F uid!=105"),
                           (never((103, EQ, -13), (am.F_DIR, EQ, "/srv/x y"), key("k")), "-a never,exit -F exit=-13 -F dir=/srv/x y -F key=k"),
                           (never((am.F_WATCH, EQ, "/a\n-a"), (am.F_PERM, EQ, 15)), "-a never,exit -F path=/a\\n-a -F perm=rwxa"),
                           (raw(am.EXCLUDE, ALWAYS, [(am.F_MSGTYPE, GE, 1307), (9, EQ, 0)]), "-a always,exclude -F msgtype>=CWD -F auid=0"),
                           (never(which=am.TASK), "-a never,task"), (never((am.F_FSTYPE, EQ, 0x74726163), which=am.FILESYSTEM),
                                                                     "-a never,filesystem -F fstype=0x74726163"),
                           (never((999, 0x08000000, 3), which=3), "-a never,3 -F 999&3")):
            self.assertEqual(am.describe(rules(rule)[0]), text)


class Told(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        for p in (mock.patch.dict(os.environ, {f"ARX_{x}_DIR": os.path.join(self.dir, x.lower()) for x in ("STATE", "CONFIG", "RUN")}),
                  mock.patch.object(auditnl, "list_rules", lambda: self.rules and rules(*self.rules)), mock.patch.dict(auditwake._state)):
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.dir, "state"))
        self.addCleanup(am._now.__setitem__, 0, None)
        am._now[0] = None
        baseline.save({"sets": {}, "meta": {}})
        self.rules = OURS

    def look(self, *found, learning=False):
        self.rules = (*found, *OURS)
        am.look()
        return am.findings(baseline.load()["sets"].get(am.SET), learning)

    def test_until_they_are_read_nothing_is_said_nor_learned(self):
        self.assertEqual(am.findings(None), [])
        self.rules = None
        am.look()
        self.assertEqual((am.findings(None), baseline.load()["sets"]), ([], {}))

    def test_what_was_there_is_told_once_and_what_is_new_afterwards_warns(self):
        first, noise, new = never(which=am.TASK), never(calls=[ADJTIMEX]), never((9, EQ, 1000))
        (f,) = self.look(first, noise)
        self.assertEqual((f["sev"], f["kind"], f["target"]["rules"]), ("info", "audit_blind", ["-a never,task"]))
        self.assertNotIn("set", f)
        self.assertEqual(self.look(first, noise), [])
        (f,) = self.look(first, noise, new, raw(am.EXCLUDE, ALWAYS, [(am.F_MSGTYPE, EQ, 1307)]))
        self.assertEqual((f["sev"], f["set"], f["item"]), ("high", "audit_mutes", "-a always,exclude -F msgtype=CWD + -a never,exit -F auid=1000"))
        self.assertIn("dejan registros fuera de lo que Arx lee: -a always,exclude -F msgtype=CWD; -a never,exit -F auid=1000", f["detail"])
        self.assertEqual(self.look(first, new, raw(am.EXCLUDE, ALWAYS, [(am.F_MSGTYPE, EQ, 1307)]))[0]["fp_key"], f["fp_key"])
        self.assertTrue(baseline.accept(f["set"], f["item"]))
        self.assertEqual(self.look(first, new), [])
        self.assertEqual([x["sev"] for x in self.look(raw(am.EXCLUDE, ALWAYS, [(am.F_MSGTYPE, EQ, 1309)]))], ["med"])

    def test_none_at_first_is_also_learned(self):
        self.assertEqual(self.look(never(calls=[ADJTIMEX])), [])
        self.assertEqual(baseline.load()["sets"], {am.SET: {}})
        self.assertEqual([f["sev"] for f in self.look(never(which=am.TASK))], ["high"])

    def test_while_it_learns_they_are_normal(self):
        self.look()
        self.assertEqual([f["sev"] for f in self.look(never(which=am.TASK), learning=True)], ["info"])
        self.assertEqual(self.look(never(which=am.TASK)), [])

    def test_the_ones_a_trial_took_out_for_a_moment_are_still_there(self):
        config.write_json(auditnl._held_path(), {"v": 2, "rules": [base64.b64encode(never(which=am.TASK)).decode(), "%%"]})
        self.assertEqual([f["target"]["rules"] for f in self.look()], [["-a never,task"]])
        os.unlink(auditnl._held_path())
        self.assertEqual(self.look(never(which=am.TASK)), [])

    def test_many_are_one_notice(self):
        self.look()
        (f,) = self.look(*(never((9, EQ, 1000 + i)) for i in range(40)))
        self.assertTrue(f["detail"].endswith("auid=1003 y 36 más"), f["detail"])
        self.assertEqual((len(f["target"]["rules"]), f["item"].count(" + ")), (32, 39))

    def test_the_sweep_asks_with_what_the_base_has(self):
        asked = []
        with mock.patch.object(am, "findings", lambda known, learning: asked.append((known, learning)) or []), \
                mock.patch.object(guard, "_quietly", lambda fn, default: fn() if "auditmute" in fn.__code__.co_freevars else default), \
                mock.patch.object(guard, "_detectors_010", lambda *a: []), mock.patch.object(guard.vitals, "take_findings", lambda: []), \
                mock.patch.object(guard.hangguard, "take_findings", lambda: []):
            try:
                guard.sweep({"sets": {am.SET: {"x": 1}}}, learning=True)
            except Exception:  # noqa: BLE001 - el resto del barrido no va con esta prueba
                pass
        self.assertEqual(asked, [({"x": 1}, True)])


class WhenTheyAreRead(unittest.TestCase):
    def test_with_arx_s_rules_already_in_place(self):
        order = []
        watch = {"ident": None, "checked": None, "down_n": 0, "down_since": None, "seen": False, "disabled": False, "kernel_at": None}
        with mock.patch.object(sensors, "_auditd_identity", lambda **k: (7, 7)), mock.patch.object(sensors, "audit_enabled_findings", lambda: []), \
                mock.patch.object(sensors, "_rules_missing_finding", lambda: []), \
                mock.patch.object(sensors, "_load_audit_rules", lambda c: order.append("pone") or 0), \
                mock.patch.object(am, "look", lambda: order.append("lee")), mock.patch.dict(auditwake._state, {"rules_removed": False, "audit_off": False}):
            sensors.audit_rules_check_inner(None, 0.0, watch)
            self.assertEqual(order, ["pone", "lee"])
            sensors.audit_rules_check_inner(None, 10.0, watch)
            self.assertEqual(order, ["pone", "lee"])
            auditwake._state["rules_removed"] = True
            sensors.audit_rules_check_inner(None, 20.0, watch)
            self.assertEqual(order, ["pone", "lee"] * 2)
            with mock.patch.object(am, "look", side_effect=OSError(5, "x")), mock.patch.object(sensors.vitals, "swallowed") as told:
                self.assertEqual(sensors.audit_rules_check_inner(None, 20.0 + sensors.AUDIT_RULES_CHECK_S, watch), [])
            told.assert_called_once()

    def test_a_new_one_is_seen_when_it_is_put(self):
        line = b'type=CONFIG_CHANGE msg=audit(1797000000.1:9): auid=0 ses=1 op=add_rule key=(null) list=4 res=1\n'
        path = os.path.join(tempfile.mkdtemp(), "audit.log")
        self.addCleanup(shutil.rmtree, os.path.dirname(path), True)
        woken, clock = [], [100.0]
        with mock.patch.dict(auditwake._state, {"rules_removed": False, "new_at": None}), \
                mock.patch.object(auditwake.time, "monotonic", lambda: clock[0]):
            w = auditwake._Watcher(woken.append, path)

            def write(data, at):
                clock[0] = at
                with open(path, "ab") as f:
                    f.write(data)
                w.check()
                return auditwake.take_rules_removed()
            self.assertFalse(write(line.replace(b"key=(null)", b'key="arx_ident"'), 100.0))
            self.assertFalse(write(line.replace(b"key=(null)", b'key="arx-lltrial"'), 100.0))
            self.assertTrue(write(line, 100.0))
            self.assertFalse(write(line, 101.0))                               # en bucle, no cada vez
            self.assertTrue(write(line.replace(b"(null)", b'"otra"'), 100.0 + auditwake.RULE_NEW_S))
            self.assertTrue(write(line.replace(b"add_rule key=(null)", b'remove_rule key="arx_ident"'), 101.0 + auditwake.RULE_NEW_S))
        self.assertEqual(woken, ["audit"] * 3)


if __name__ == "__main__":
    unittest.main()
