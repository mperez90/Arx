"""The per-line seal of the log and the rule of its retention: the part that touches no file (fsseal)."""
import os
import sys
import unittest

os.environ["ARX_LANG"] = "es"

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fsseal, logchain  # noqa: E402

SEED = bytes(range(32))
SEED2 = bytes(range(1, 33))
CID = "ab" * 16
KEY = b"k" * 32
DAY = 86400


def start():
    return {"seq": -1, "head": logchain.genesis_prev(CID), "kd2": 1}


def lines(n, kind="x", first=0):
    return [({"kind": kind, "i": first + i, "at": "2026-12-26T10:00:00+00:00"}, None) for i in range(n)]


class Log:
    """What the log does with the seals, in memory: the tree is stored (dump/load) before each line is written."""

    def __init__(self):
        self.st, self.tree, self.out = start(), None, []

    def add(self, items, write=None, seed=SEED):
        self.tree, chains, changed = fsseal.seal(self.tree, seed, CID, 0, KEY, self.st, items)
        self.tree = fsseal.Tree.load(self.tree.dump())
        assert self.tree is not None
        for (e, _x), c in list(zip(items, chains))[:write]:
            body = {**e, logchain.FIELD: c}
            self.st["seq"], self.st["head"] = c["seq"], logchain.head_of(body)
            self.out.append(body)
        return changed

    def old(self, items):
        """The lines of a version without the per-line seal."""
        for e, x in items:
            self.out.append(logchain._seal_body(e, self.st, (0, KEY), x))


def judge(out, front=None, tid=None):
    j = fsseal.Judge(front, tid)
    j.cid = CID
    bad = []
    for body in out:
        p = j.line(body, body[logchain.FIELD], logchain.head_of(body))
        if p:
            bad.append((body[logchain.FIELD]["seq"], p))
    return j, bad


def first_front():
    return fsseal.Frontier.from_seed(SEED), fsseal.tree_id(SEED)


class TestTree(unittest.TestCase):
    def test_fixed_vectors(self):
        """The same seed gives the same keys in every version: a frontier kept outside has to work years later."""
        f = fsseal.Frontier.from_seed(SEED)
        got = [f.key(i).hex()[:16] for i in (1, 2, 3, 1024, fsseal.TOP - 1)]
        node = SEED
        import hashlib
        import hmac
        for level in range(fsseal.DEPTH - 1, -1, -1):
            node = hmac.new(node, b"arx-fs-right" if 1024 >> level & 1 else b"arx-fs-left", hashlib.sha256).digest()
        self.assertEqual(node.hex()[:16], got[3])
        self.assertEqual(got, VECTORS)
        self.assertEqual(fsseal.tree_id(SEED), VECTOR_ID)

    def test_a_spent_key_is_gone_and_the_rest_stay(self):
        a = fsseal.Frontier.from_seed(SEED)
        for n in (2, 3, 7, 8, 1023, 1024, 1025, 40000, 1 << 21):
            ref = fsseal.Frontier.from_seed(SEED)
            want = ref.key(n), ref.key(n + 5), ref.key(fsseal.TOP - 1)
            a.seek(n)
            self.assertIsNone(a.key(n - 1))
            self.assertEqual((a.key(n), a.key(n + 5), a.key(fsseal.TOP - 1)), want)
            self.assertLessEqual(len(a.nodes), fsseal.DEPTH)
            self.assertEqual(fsseal.Frontier.loads(a.dumps()).nodes, a.nodes)
        self.assertRaises(ValueError, a.seek, 5)

    def test_the_file_keeps_everything_and_a_damaged_one_is_not_read(self):
        log = Log()
        log.add(lines(3))
        data = log.tree.dump()
        self.assertEqual(len(data), fsseal.FILE_MIN)
        self.assertEqual(fsseal.Tree.load(data).dump(), data)
        self.assertIsNone(fsseal.Tree.load(data[:100]))
        self.assertIsNone(fsseal.Tree.load(b"\0" + data[1:]))
        self.assertIsNone(fsseal.Tree.load(data[:60] + b"\1\1" + data[62:]))

    def test_a_cut_between_the_sectors_of_the_file(self):
        """The first sector is written before the others (or after): either way the frontier can be read."""
        log = Log()
        for _ in range(6):
            log.add(lines(200))
            before = log.tree.dump()
            t = fsseal.Tree.load(before)
            _t, _c, _ch = fsseal.seal(t, SEED, CID, 0, KEY, dict(log.st), lines(200))
            after = t.dump()
            mixed = fsseal.Tree.load(after[:512] + before[512:])
            self.assertEqual(mixed.front.nodes, t.front.nodes)
            self.assertEqual((mixed.count, mixed.last), (t.count, t.last))


class TestSeal(unittest.TestCase):
    def test_every_line_checks_with_the_first_frontier_and_with_a_later_one(self):
        log = Log()
        for i in range(5):
            log.add(lines(3, first=i * 3))
            if i == 1:
                later = log.tree.front.copy()
        self.assertEqual(judge(log.out)[1], [])
        j, bad = judge(log.out, *first_front())
        self.assertEqual((bad, j.checked), ([], 15))
        j, bad = judge(log.out, later, log.tree.tid)
        self.assertEqual((bad, j.checked), ([], 9))

    def test_another_line_in_its_place_is_seen(self):
        log = Log()
        log.add(lines(4))
        body = {**log.out[2], "i": 77}
        chain = {k: v for k, v in body[logchain.FIELD].items() if k != "mac"}
        body[logchain.FIELD] = chain
        chain["mac"] = logchain.mac_of(KEY, body)         # con la llave de la época, pero sin la de la línea
        _j, bad = judge([*log.out[:2], body], *first_front())
        self.assertEqual([s for s, _p in bad], [2])

    def test_the_state_of_the_check_continues_where_it_was(self):
        log = Log()
        log.add(lines(6))
        j, bad = judge(log.out[:3], *first_front())
        k = fsseal.Judge(fsseal.Frontier.loads(j.front.dumps()), j.want_tid, __import__("json").loads(
            __import__("json").dumps(j.state())))
        k.cid = CID
        self.assertIsNotNone(k.line(log.out[1], log.out[1][logchain.FIELD], "x"))    # una hoja no vuelve atrás
        k = fsseal.Judge(fsseal.Frontier.loads(j.front.dumps()), j.want_tid, j.state())
        self.assertEqual([k.line(b, b[logchain.FIELD], logchain.head_of(b)) for b in log.out[3:]], [None] * 3)

    def test_the_same_request_gives_the_same_seals_and_another_does_not(self):
        log = Log()
        log.add(lines(2))
        st, tree = dict(log.st), log.tree
        t1, c1, ch1 = fsseal.seal(tree, SEED, CID, 0, KEY, st, lines(1, "a"))
        t1 = fsseal.Tree.load(t1.dump())
        t2, c2, ch2 = fsseal.seal(t1, SEED, CID, 0, KEY, st, lines(1, "a"))
        self.assertEqual((c1, ch1, ch2), (c2, True, False))
        with self.assertRaises(fsseal.Refused) as e:
            fsseal.seal(t2, SEED, CID, 0, KEY, st, lines(1, "b"))
        self.assertEqual((e.exception.why, e.exception.fields["lost"]), ("fs_gap", 1))

    def test_a_cut_after_the_seal_is_said_and_the_next_key_is_used(self):
        for written in (0, 1, 2):
            log = Log()
            log.add(lines(2))
            log.add(lines(3), write=written)
            rel = fsseal.relation(log.tree.info(), log.st["seq"], log.st["head"])
            self.assertEqual(rel, ("gap", 3 - written))
            log.add([({"kind": "log_seal_gap", "at": "x"}, None), *lines(1)])
            log.add(lines(2))
            c = log.out[2 + written][logchain.FIELD]
            self.assertEqual((c["fs_lost"], c["fs_off"]), (3 - written, 3 - written))
            j, bad = judge(log.out, *first_front())
            self.assertEqual((bad, j.checked), ([], 6 + written))
            self.assertEqual([n["lost"] for n in j.notes], [3 - written])

    def test_two_cuts_in_a_row_add_up(self):
        for written in (0, 1):
            log = Log()
            log.add(lines(2))
            log.add(lines(2), write=0)
            log.add([({"kind": "log_seal_gap", "at": "x"}, None), *lines(2)], write=written)
            log.add([({"kind": "log_seal_gap", "at": "x"}, None), *lines(1)])
            self.assertEqual(log.out[2 + written][logchain.FIELD]["fs_lost"], 5 if not written else 2)
            self.assertEqual(judge(log.out, *first_front())[1], [])
            log = Log()
            log.add(lines(2))
            log.add(lines(2), write=0)
            log.add([({"kind": "log_seal_gap", "at": "x"}, None), *lines(2)], write=written)
            frm, prev = log.st["seq"] + 1, log.st["head"]
            log.old(lines(2))
            log.add([({"kind": "log_seal_bound", "at": "x"}, {"fs_bound": {"from": frm, "to": frm + 1, "n": 2,
                                                                           "prev": prev}})])
            self.assertEqual(judge(log.out, *first_front())[1], [])

    def test_confirmed_lines_that_are_missing_need_the_warning(self):
        log = Log()
        log.add(lines(2))
        kept = dict(log.st)
        log.add(lines(1))
        log.add(lines(1))
        self.assertEqual(fsseal.relation(log.tree.info(), kept["seq"], kept["head"]), ("behind", 2))
        log.st, log.out = kept, log.out[:2]
        with self.assertRaises(fsseal.Refused) as e:
            log.add([({"kind": "log_seal_gap"}, None)])
        self.assertEqual((e.exception.why, e.exception.fields["lost"]), ("fs_behind", 2))
        log.add([({"kind": "log_tamper"}, None)])
        self.assertEqual(judge(log.out, *first_front())[1], [])

    def test_a_clean_stop_leaves_nothing_pending(self):
        log = Log()
        log.add(lines(2))
        self.assertTrue(log.tree.settle(log.st["seq"], log.st["head"]))
        self.assertFalse(log.tree.settle(log.st["seq"], log.st["head"]))
        t = fsseal.Tree.load(log.tree.dump())
        self.assertEqual(fsseal.relation(t.info(), log.st["seq"], log.st["head"]), ("ok", 0))
        self.assertEqual(fsseal.relation(t.info(), 0, "00" * 32)[0], "behind")
        log.add(lines(2))
        self.assertEqual(judge(log.out, *first_front())[1], [])


class TestBound(unittest.TestCase):
    def ask(self, log, frm, prev, n=None):
        to = log.st["seq"]
        return [({"kind": "log_seal_bound", "at": "x"},
                 {"fs_bound": {"from": frm, "to": to, "n": n or to - frm + 1, "prev": prev}})]

    def test_lines_of_an_earlier_version_are_bound(self):
        """Down to a version without the per-line seal and up again: with nothing pending, or with a batch of which part
        was written."""
        for written, lost in ((None, 0), (1, 2), (0, 3)):
            log = Log()
            log.add(lines(2))
            log.add(lines(3), write=written)
            frm, prev = log.st["seq"] + 1, log.st["head"]
            log.old(lines(4))
            self.assertEqual(fsseal.relation(log.tree.info(), log.st["seq"], log.st["head"]), ("ahead", 3))
            with self.assertRaises(fsseal.Refused):
                fsseal.seal(fsseal.Tree.load(log.tree.dump()), SEED, CID, 0, KEY, log.st, lines(1))
            log.add([*self.ask(log, frm, prev), *lines(1)])
            log.add(lines(1))
            b = next(x for x in log.out if x["kind"] == "log_seal_bound")[logchain.FIELD]["fs_bound"]
            self.assertEqual((b["lost"], b["n"]), (lost, 4))
            j, bad = judge(log.out, *first_front())
            self.assertEqual(bad, [])
            self.assertEqual(judge(log.out)[1], [])

    def test_only_from_where_the_tree_was(self):
        """The binding uses the key of the first line of the span: once spent, no span can be put there."""
        log = Log()
        log.add(lines(2))
        frm, prev = log.st["seq"] + 1, log.st["head"]
        log.add(lines(2))
        log.add(lines(1))
        out = log.out
        log.st, log.out = {"seq": 1, "head": prev, "kd2": 1}, out[:2]
        log.old(lines(6))
        with self.assertRaises(fsseal.Refused) as e:
            log.add(self.ask(log, frm, prev))
        self.assertEqual(e.exception.why, "fs_bound")

    def test_unbound_lines_are_a_problem_and_a_changed_binding_too(self):
        log = Log()
        log.add(lines(2))
        frm, prev = log.st["seq"] + 1, log.st["head"]
        log.old(lines(2))
        j, bad = judge(log.out)
        self.assertEqual((bad, j.n_open, j.open[0]), ([], 2, 2))
        log.add(self.ask(log, frm, prev))
        body = log.out[-1]
        c = body[logchain.FIELD]
        other = {**body, logchain.FIELD: {k: v for k, v in c.items() if k != "fs_bound"}}
        self.assertEqual(len(judge([*log.out[:-1], other])[1]), 1)
        other = {**body, logchain.FIELD: {**c, "fs_bound": {**c["fs_bound"], "n": 1}}}
        self.assertEqual(len(judge([*log.out[:-1], other])[1]), 1)
        other = {**body, logchain.FIELD: {**c, "fs_bound": {**c["fs_bound"], "mac": "0" * 64}}}
        self.assertEqual(len(judge([*log.out[:-1], other], *first_front())[1]), 1)

    def test_a_log_from_before_starts_its_tree_without_a_word(self):
        log = Log()
        log.old(lines(5))
        log.add(lines(2))
        self.assertEqual(log.out[5][logchain.FIELD]["fs_tree"], fsseal.tree_id(SEED))
        self.assertNotIn("fs_off", log.out[5][logchain.FIELD])
        j, bad = judge(log.out, *first_front())
        self.assertEqual((bad, j.checked), ([], 2))

    def test_the_keys_change_only_with_the_line_that_says_so(self):
        log = Log()
        log.add(lines(2))
        other = Log()
        other.st, other.out = dict(log.st), list(log.out)
        other.add(lines(1), seed=SEED2)
        self.assertEqual(len(judge(other.out)[1]), 1)
        log.add([({"kind": "log_rekey", "at": "x"}, None)], write=0)
        chains = log.tree.pairs
        self.assertEqual(len(chains), 1)
        # la línea del cambio va con el árbol viejo; la siguiente, con el nuevo: salen juntas
        log2 = Log()
        log2.add(lines(2))
        log2.add([({"kind": "log_rekey", "at": "x"}, None)])
        log2.tree = fsseal.Tree.load(log2.tree.after_rekey(SEED2).dump())
        log2.add(lines(2), seed=SEED2)
        self.assertEqual((log2.tree.count, log2.tree.seq), (3, 1))
        self.assertEqual(judge(log2.out)[1], [])
        j, bad = judge(log2.out[3:], fsseal.Frontier.from_seed(SEED2), fsseal.tree_id(SEED2))
        self.assertEqual((bad, j.checked), ([], 2))


class TestRule(unittest.TestCase):
    now = 2_000_000_000.0

    def files(self, *days, mb=10):
        return [{"name": f"f{i}", "bytes": mb << 20, "at": self.now - d * DAY} for i, d in enumerate(days)]

    def test_count_space_and_age(self):
        fs = self.files(300, 200, 100, 50, 10)
        r = {"files": 2, "bytes": 256 << 20, "days": 0}
        self.assertEqual(fsseal.due(fs, r, self.now), {})
        self.assertEqual(fsseal.due(fs, {**r, "bytes": 15 << 20}, self.now), {"f0": "space", "f1": "space"})
        self.assertEqual(fsseal.due(fs, {**r, "bytes": 0}, self.now), {"f0": "count", "f1": "count", "f2": "count"})
        self.assertEqual(fsseal.due(fs, {**r, "days": 90}, self.now), {"f0": "age", "f1": "age", "f2": "age"})
        self.assertEqual(fsseal.due(fs, {**r, "days": 90}, self.now - 250 * DAY), {})

    def test_a_lower_rule_does_not_reach_recent_files(self):
        old, new = {"files": 12, "bytes": 256 << 20, "days": 0}, {"files": 1, "bytes": 0, "days": 5}
        held = fsseal.change_rule({"now": old, "past": []}, new, self.now)
        fs = self.files(100, 20, 10, 1)
        self.assertEqual(fsseal.removable(fs, held, self.now), {"f0": "count"})
        self.assertEqual(fsseal.removable(fs[1:], held, self.now), {})
        self.assertEqual(fsseal.removable(fs, held, self.now, full=True), {"f0": "count", "f1": "full", "f2": "full"})
        self.assertEqual(list(fsseal.removable(fs, held, self.now + 31 * DAY)), ["f0", "f1", "f2", "f3"])
        # subirla y volver a bajarla no acorta la espera de la primera
        again = fsseal.change_rule(fsseal.change_rule(held, old, self.now), new, self.now)
        self.assertEqual(fsseal.removable(fs[1:], again, self.now), {})

    def test_the_lines_say_whether_the_rule_was_kept(self):
        at = "2026-12-26T10:00:00+00:00"
        now = fsseal.when(at)
        rule = {"files": 1, "bytes": 0, "days": 0}

        def keeper(first):
            k = fsseal.Keeper()
            for i in range(3):
                self.assertIsNone(k.line({"kind": "x", "at": at}, {"cont": {
                    "file": f"f{i}", "bytes": 10, "at": now - (90 - i) * DAY}}))
            self.assertIsNone(k.line({"kind": "log_keep_rule", "at": at, "rule": first, "previous": None}, {}))
            return fsseal.Keeper(__import__("json").loads(__import__("json").dumps(k.state())))

        gone = {"kind": "log_rotated", "at": at, "removed": ["f0", "f1"], "rule": rule,
                "removed_why": {"f0": "count", "f1": "count"}}
        k = keeper(rule)
        self.assertIsNone(k.line(gone, {}))
        self.assertEqual([f["name"] for f in k.files], ["f2"])
        self.assertIsNotNone(keeper({**rule, "files": 2}).line(gone, {}))
        self.assertIsNotNone(keeper(rule).line({**gone, "removed": ["f0", "f1", "f2"], "removed_why": {
            "f0": "count", "f1": "count", "f2": "count"}}, {}))
        self.assertIsNotNone(keeper(rule).line({**gone, "removed_why": {}}, {}))
        self.assertIsNone(keeper(rule).line({k: v for k, v in gone.items() if k not in ("rule", "removed_why")}, {}))


VECTORS = ["43ba2b7eae4b10cc", "d36c3b7a9e36c8e2", "63a4c22047291d4d", "7187b92db6bff3d9", "5853b8ba37f3cb74"]
VECTOR_ID = "5ef25b7bcbda9eb5"

if __name__ == "__main__":
    unittest.main()
