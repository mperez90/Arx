"""0.1.3: a set-uid or set-gid bit counts by the call and its mode, with any key of the audit log."""
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import auditrules, auditwake, sensors, setid  # noqa: E402

X64, ARM64, X86 = "c000003e", "c00000b7", "40000003"


def event(serial, arch, number, args, key='"arx_cfg"', success="yes", made=False, path="/usr/local/bin/tool", code="0"):
    a = " ".join(f"a{i}={v}" for i, v in enumerate((*args, "0", "0", "0", "0")[:4]))
    head = f"msg=audit(1765000000.100:{serial}):"
    return [f"type=SYSCALL {head} arch={arch} syscall={number} success={success} exit={code} {a} items=1 ppid=1 "
            f'pid=4294967 auid=1000 uid=0 gid=0 euid=0 ses=3 comm="x" exe="/usr/bin/x" key={key}',
            f'type=CWD {head} cwd="/"',
            f'type=PATH {head} item=0 name="{path}" inode=12 dev=00:1f mode=0104755 ouid=0 ogid=0 '
            f'nametype={"CREATE" if made else "NORMAL"}']


def mode(ev):
    return setid.mode_of(sensors._syscall_of(ev), ev)


class Mode(unittest.TestCase):
    def both(self, ev, want):
        self.assertEqual(mode(ev), want)
        self.assertEqual(setid.puts(ev), bool(want & setid.BITS))
        self.assertEqual(bool(setid.MAY_BE_RAW.search("\n".join(ev).encode())), bool(want & setid.BITS))

    def test_each_call_has_its_argument(self):
        self.both(event(1, X64, 90, ("7ffd00000000", "9ed")), 0o4755)
        self.both(event(1, X64, 91, ("3", "5ed")), 0o2755)
        self.both(event(1, X64, 268, ("ffffff9c", "55d0c0000ded", "9ed")), 0o4755)
        self.both(event(1, ARM64, 53, ("ffffff9c", "ffffc0000ded", "9ed")), 0o4755)
        self.both(event(1, X86, 15, ("ff000000", "ded")), 0o6755)

    def test_the_mode_with_the_type_of_the_file(self):
        """os.chmod(p, os.stat(p).st_mode | S_ISUID)"""
        self.both(event(1, X64, 90, ("7ffd00000000", "89ed")), 0o4755)
        self.both(event(1, ARM64, 52, ("3", "89ed")), 0o4755)
        self.both(event(1, X64, 90, ("7ffd00000000", "81ed")), 0o755)

    def test_plain_modes_and_pointers(self):
        self.both(event(1, X64, 90, ("7ffd00000ded", "1ed")), 0o755)
        self.both(event(1, X64, 268, ("ffffff9c", "55d0c0000ded", "1ff")), 0o777)

    def test_another_call_is_nothing(self):
        self.both(event(1, X64, 82, ("7ffd00000ded", "9ed", "9ed")), 0)

    def test_a_file_made_with_the_bit(self):
        self.assertEqual(mode(event(1, X64, 257, ("ffffff9c", "55d0c0000000", "241", "9ed"), made=True, code="3")), 0o4755)
        self.assertEqual(mode(event(1, X64, 85, ("55d0c0000000", "9ed"), made=True, code="3")), 0o4755)
        self.assertEqual(mode(event(1, ARM64, 33, ("ffffff9c", "55d0c0000000", "89ed"), made=True)), 0o4755)
        self.assertEqual(mode(event(1, X64, 257, ("ffffff9c", "55d0c0000000", "410002", "9ed"), code="3")), 0o4755)

    def test_a_file_that_was_there_keeps_its_mode(self):
        self.assertEqual(mode(event(1, X64, 257, ("ffffff9c", "55d0c0000000", "241", "9ed"), code="3")), 0)

    def test_an_open_that_makes_nothing_does_not_use_its_mode(self):
        self.assertEqual(mode(event(1, X64, 257, ("ffffff9c", "55d0c0000000", "80000", "9ed"), code="3")), 0)

    def test_an_architecture_out_of_the_table(self):
        self.assertEqual(mode(event(1, "c00000f3", 52, ("3", "89ed"))), 0o4755)
        self.assertEqual(mode(event(1, "c00000f3", 53, ("ffffff9c", "3f0000000ded", "9ed"))), 0o4755)
        self.assertEqual(mode(event(1, "c00000f3", "x", ("3", "zz"))), 0)

    def test_the_table_and_the_rules_name_the_same_calls(self):
        named = {n for t in setid._NUMBERS.values() for n in t.values()}
        self.assertEqual(named, {n for n, _m, _f in setid.SYSCALLS})
        self.assertLessEqual(set(setid.CREATES), named)


class Log(unittest.TestCase):
    """The whole way: from the lines of the log to the finding."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.log = os.path.join(d.name, "audit.log")
        state = os.path.join(d.name, "state")
        os.mkdir(state)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": state, "ARX_CONFIG_DIR": state}),
                  mock.patch.object(sensors, "_audit_log_path", lambda: self.log),
                  mock.patch.object(sensors, "_audit_pending", {}),
                  mock.patch.object(sensors, "_audit_seen", {"key": None, "until": None}),
                  mock.patch.object(sensors, "_note_writer", self.wrote)):
            p.start()
            self.addCleanup(p.stop)
        self.writers = []
        open(self.log, "w").close()
        sensors._audit_poll()

    def wrote(self, records, _dirs):
        self.writers.append(records)
        return False

    def queued(self, *events):
        with open(self.log, "a", encoding="utf-8", newline="\n") as f:
            f.write("".join(line + "\n" for ev in events for line in ev))
        sensors._audit_poll()
        return {k: v for k, v in sensors._audit_pending.items() if v}

    def test_with_the_key_of_a_watched_folder(self):
        ev = event(7, X64, 90, ("7ffd00000000", "9ed"))
        self.assertEqual(self.queued(ev), {sensors.PRIVBIT_KEY: [ev]})
        self.assertEqual(self.writers, [ev])          # and who wrote it is still noted

    def test_with_a_key_of_the_administrator_or_none(self):
        a, b = event(7, X64, 90, ("0", "9ed"), key='"perm_mod"'), event(8, X64, 90, ("0", "9ed"), key="(null)")
        self.assertEqual(self.queued(a, b), {sensors.PRIVBIT_KEY: [a, b]})
        self.assertEqual(self.writers, [])

    def test_its_own_key_counts_once(self):
        ev = event(7, X64, 90, ("0", "9ed"), key='"arx_privbit"')
        self.assertEqual(self.queued(ev), {sensors.PRIVBIT_KEY: [ev]})

    def test_a_plain_mode_is_nothing(self):
        self.assertEqual(self.queued(event(7, X64, 90, ("0", "1ed")), event(8, X64, 90, ("0", "9ed"), success="no")), {})
        self.assertEqual(len(self.writers), 2)

    def test_the_finding(self):
        self.queued(event(7, X64, 90, ("0", "89ed")))
        with mock.patch("arx.modules.pkgtx.judge", lambda ev, checker=None: ("unexplained", None)):
            got = sensors.read_privbit_events(None, {"suid": set(), "sgid": set()})
        self.assertEqual([(f["kind"], f["target"]["path"]) for f in got], [("suid_new", "/usr/local/bin/tool")])

    def test_a_file_without_a_name_is_not_its_folder(self):
        self.queued(event(7, X64, 257, ("ffffff9c", "0", "410001", "9ed"), path="/srv", code="3"))
        with mock.patch("arx.modules.pkgtx.judge", lambda ev, checker=None: ("unexplained", None)):
            got = sensors.read_privbit_events(None, {"suid": set(), "sgid": set()})
        self.assertEqual([f["target"]["path"] for f in got], ["/srv/#12"])

    def test_it_wakes_the_guard(self):
        with open(self.log, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(event(7, X64, 90, ("0", "9ed"))) + "\n")
        self.assertTrue(setid.MAY_BE_RAW.search(open(self.log, "rb").read()))
        self.assertIs(auditwake.setid, setid)


class Rules(unittest.TestCase):
    def test_every_rule_loads_where_its_call_exists(self):
        for arch, mach in (("b64", "x86_64"), ("b32", "x86_64"), ("b64", "aarch64")):
            with self.subTest(arch=arch, mach=mach):
                for rule in setid.rules(arch, "k"):
                    problem = auditrules.rule_problem(rule, mach)
                    self.assertIn(problem[0] if problem else None, (None, "syscall"), rule)
                    self.assertIn("success=1", rule)

    def test_an_open_only_when_it_may_make_a_file(self):
        by = {r[r.index("-S") + 1]: " ".join(r) for r in setid.rules("b64", "k")}
        self.assertIn("a3&0xc00 -F a2&0x400040", by["openat"])
        self.assertIn("a2&0xc00 -F a1&0x400040", by["open"])
        self.assertNotIn("0x400040", by["fchmodat"])

    def test_the_wanted_rules_carry_them(self):
        want = [" ".join(r) for r in sensors._wanted_rules() if r[-1] == sensors.PRIVBIT_KEY]
        self.assertTrue(any("-S openat " in r for r in want))
        self.assertTrue(json.dumps(want))


if __name__ == "__main__":
    unittest.main()
