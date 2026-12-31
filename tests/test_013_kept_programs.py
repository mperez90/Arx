"""kept: lo que los programas del gate siguen negando sin él, hasta cuándo, y cómo pasa del gate que se va al que llega."""
import errno
import inspect
import os
import signal
import struct
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from _bpfvm import VM, HashMap  # noqa: E402

from arx.modules import bpflsm as b  # noqa: E402
from arx import config  # noqa: E402
from arx.modules import gate, gaterelay, gatesign, kbrake, kept, kguard, resumeguard, selfprotect  # noqa: E402

SEC = 1_000_000_000
NOW = 5000 * SEC
CG = 4242                       # el cgroup del intérprete


def bare(high=CG, cgroup=1):
    """Un cuaderno sin núcleo: descriptores de mentira y los mapas del intérprete."""
    book = kept.Book.__new__(kept.Book)
    book.fds = {"hb": 11, "log": 12}
    book.high, book.cgroup, book.task, book.released, book.offset = high, cgroup, None, False, 0
    book.last, book.trouble = 0.0, None
    book.lock, book._main = kept.threading.Lock(), kept.threading.Event()
    return book


class Verdicts(unittest.TestCase):
    """El final común de lo que niega, en el intérprete."""

    def run_it(self, age, kind=kept.KNOWN, high=CG, home=1, times=1, known=(), alone=False):
        book = bare(high, home)
        maps = {11: HashMap(4, 16, {struct.pack("<I", 0): struct.pack("<QQ", NOW - age if age >= 0 else b.BEAT_RELEASED, high),
                                    struct.pack("<I", 1): bytes(16)}),
                12: HashMap(16, 16)}
        with mock.patch.object(kept, "current", book):
            body = [b.mov_imm(6, 5), *(kept.only_alive([b.mov_imm(0, -1)]) if alone else
                                       kept.refuse([b.mov_imm(0, -1)], kept.POWER, kind, known)),
                    "allow", b.mov_imm(0, 0), b.exit_()]
            code = b.assemble(body)
        for _ in range(times):
            vm = VM(maps, now=NOW)
            got = vm.run(code)
            for fd, m in maps.items():
                m.items = vm.items(fd)       # lo escrito por puntero
        return got, struct.unpack("<QQ", maps[11].items[struct.pack("<I", 1)]), maps[12].items

    def test_with_the_gate_alive_it_denies_and_writes_nothing(self):
        for kind in (kept.KNOWN, kept.LISTED, kept.WAITS):
            self.assertEqual(self.run_it(SEC, kind), (-1, (0, 0), {}), kind)

    def test_without_it_until_the_grace_is_over(self):
        got, total, rows = self.run_it(60 * SEC, times=3)
        self.assertEqual((got, total), (-1, (3, 0)))
        self.assertEqual([struct.unpack("<QQ", v) for v in rows.values()], [(3, NOW)])       # una fila, no tres
        self.assertEqual(self.run_it(b.GATE_GRACE_NS)[0], -1)
        self.assertEqual(self.run_it(b.GATE_GRACE_NS + 1), (0, (0, 0), {}))

    def test_released_it_denies_nothing(self):
        for kind in (kept.KNOWN, kept.LISTED, kept.WAITS):
            self.assertEqual(self.run_it(-1, kind), (0, (0, 0), {}), kind)

    def test_what_was_born_after_its_last_look_is_let_through_and_told(self):
        self.assertEqual(self.run_it(60 * SEC, kept.LISTED)[:2], (-1, (1, 0)))
        self.assertEqual(self.run_it(60 * SEC, kept.LISTED, high=CG - 1)[:2], (0, (0, 1)))
        self.assertEqual(self.run_it(60 * SEC, kept.LISTED, high=CG - 1, known=((6, 5),))[:2], (-1, (1, 0)))
        self.assertEqual(self.run_it(60 * SEC, kept.LISTED, home=CG), (0, (0, 0), {}))       # el servicio del gate que vuelve

    def test_nobody_waits_for_an_answer_that_will_not_come(self):
        self.assertEqual(self.run_it(60 * SEC, kept.WAITS)[:2], (0, (0, 1)))

    def test_only_alive(self):
        self.assertEqual(self.run_it(SEC, alone=True)[0], -1)
        self.assertEqual(self.run_it(kept.ORPHAN_NS + 1, alone=True), (0, (0, 0), {}))

    def test_without_a_book_the_program_is_the_same(self):
        with mock.patch.object(kept, "current", None):
            self.assertEqual(kept.refuse([b.mov_imm(0, -1)], kept.POWER), [b.mov_imm(0, -1), b.exit_()])


class TheBeat(unittest.TestCase):
    def setUp(self):
        self.book, self.wrote = bare(), []
        p = mock.patch.object(b, "map_update", lambda fd, k, v, *a: self.wrote.append((fd, struct.unpack("<QQ", v))))
        p.start()
        self.addCleanup(p.stop)

    def test_one_write_a_second_in_one_map(self):
        for _ in range(50):
            self.book.beat_due()
        self.assertEqual([w[0] for w in self.wrote], [11])

    def test_the_clock_is_the_one_that_stops_while_suspended(self):
        with mock.patch.object(kept.time, "monotonic_ns", lambda: 77 * SEC):
            self.book.beat()
        self.assertEqual(self.wrote[-1][1][0], 77 * SEC)

    def test_leaving_is_noticed_at_once_and_nothing_beats_again(self):
        self.book.leave()
        age = time.monotonic_ns() - self.wrote[-1][1][0]
        self.assertTrue(kept.ORPHAN_NS < age < kept.ORPHAN_NS + 5 * SEC)
        self.book.beat()
        self.assertEqual(len(self.wrote), 1)

    def test_released_stays_released(self):
        self.book.leave()
        self.book.release()
        self.book.beat()
        self.assertEqual(self.wrote[-1][1][0], b.BEAT_RELEASED)

    def test_a_start_that_hangs_does_not_beat_for_ever(self):
        t = self.book.start_beating(every=0.01, most=0.05)
        t.join(5)
        self.assertFalse(t.is_alive())


class Bpffs(unittest.TestCase):
    """bpffs en un directorio corriente: cada fijado, un fichero con el id del objeto."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root, self.path = d.name, os.path.join(d.name, "arx-sec-1")
        os.mkdir(self.path)
        self.told, self.denied, self.wrote = [], False, []
        self.ids: dict[int, int] = {}
        self.sec = mock.Mock(path=self.path, pinned=True, ids={})
        self.sec.guard_ids.side_effect = self.sec.ids.update
        self.sec.forget_ids.side_effect = lambda ns: [self.sec.ids.pop(n) for n in ns]
        self.keeper = mock.Mock(sec=self.sec, kc=None, mg=None, kc_mode="off", mg_mode="off", kept_told=self.told.append)
        self.keeper._me.return_value = (7, 9)
        for p in (mock.patch.object(b, "obj_pin", self.pin), mock.patch.object(b, "obj_get", self.get),
                  mock.patch.object(kept, "object_id", lambda fd: self.ids.get(fd)),
                  mock.patch.object(b, "map_info", lambda fd: {"id": 100 + fd, "key": 4, "value": 16, "max": 2}),
                  mock.patch.object(b, "map_update", lambda *a: self.wrote.append(a)),
                  mock.patch.object(kept, "newest_cgroup", lambda whole=False: 50),
                  mock.patch.object(kept, "current", bare())):
            p.start()
            self.addCleanup(p.stop)

    def pin(self, fd, path):
        with open(path, "x", encoding="ascii") as f:
            f.write(str(self.ids[fd]))

    def get(self, path, flags=0):
        if self.denied:
            raise b.BpfError(errno.EPERM, "BPF_OBJ_GET")
        if not os.path.exists(path):
            raise b.BpfError(errno.ENOENT, "BPF_OBJ_GET")
        return os.open(path, os.O_RDONLY)

    def put(self, *names):
        for n in names:
            with open(os.path.join(self.path, n), "w", encoding="ascii") as f:
                f.write("0")

    def stays(self, links=None, told=True):
        h = kept.Handover(self.keeper)
        self.ids.update({11: 1, 12: 2, 21: 21, 22: 22})
        self.brake = mock.Mock(links={"open": 31} if links is None else links, tgid_fd=21, cg_fd=22)
        self.ids.update({fd: 1000 + fd for fd in self.brake.links.values()})
        h.brake = lambda: (self.brake, told)
        return h

    def names(self):
        out = {}
        for n in kept.left_in(self.path):
            with open(os.path.join(self.path, n), encoding="ascii") as f:
                out[n] = f.read()
        return out


class TheHandover(Bpffs):
    def test_a_kernel_with_nothing_left_is_claimed(self):
        h = self.stays()                     # ENOENT llega como BpfError, que no es FileNotFoundError
        self.assertTrue(h.claim())
        self.assertIsNone(h.why)

    def test_not_registered_yet_it_waits_and_tries_again(self):
        self.put("k_m_hb", "k_brake_open")
        h, self.denied = self.stays(), True
        self.assertFalse(h.tick())
        self.assertEqual((h.status()["on"], h.why), (False, "waiting: not registered in the set yet"))
        self.assertEqual(self.names()["k_brake_open"], "0")
        self.denied = False
        self.assertTrue(h.tick())
        self.assertIsNone(h.why)

    def test_each_name_goes_from_the_old_to_the_new_without_being_missing(self):
        self.put("k_brake_open", "k_brake_gone", "k_guard_x")
        h, missing, real = self.stays(), [], os.unlink
        with mock.patch.object(os, "unlink", lambda p, *a, **k: (missing.append(os.path.basename(p)), real(p))[1]):
            self.assertTrue(h.tick())
        self.assertNotIn("k_brake_open", missing)
        self.assertEqual(self.names(), {"k_brake_open": "1031", "k_m_hb": "1", "k_m_log": "2", "k_m_tgid": "21",
                                        "k_m_cg": "22"})
        self.assertFalse(h.tick())           # nada que hacer

    def test_what_is_not_loaded_yet_leaves_the_old_one_in_place(self):
        self.put("k_brake_open", "k_mod_load")
        self.keeper.mg_mode = "enforce"
        self.stays(links={}, told=False).tick()
        self.assertEqual({k: v for k, v in self.names().items() if not k.startswith("k_m_")},
                         {"k_brake_open": "0", "k_mod_load": "0"})

    def test_the_brake_inherits_before_taking_the_names(self):
        self.put("k_brake_open", "k_m_tgid")
        h, seen = self.stays(), []
        self.brake.inherit.side_effect = lambda *a: seen.append(self.names()["k_brake_open"])
        h.tick()
        h.tick()
        self.assertEqual(seen, ["0"])

    def test_the_hook_put_on_demand_keeps_its_name_until_the_new_one_has_it(self):
        self.put("k_brake_open", "k_brake_file_permission", "k_m_tgid")
        h = self.stays()
        self.brake.frozen, self.brake.engaged, self.brake.attach_why = {}, False, None
        self.brake.inherit.side_effect = lambda *a: self.brake.frozen.update({7: 1})   # lo que dejó el anterior sigue parado
        h.brake = lambda: (self.brake, kbrake.Brake.ready(self.brake))
        self.brake.frozen_cg = {}
        h.tick()
        self.assertEqual((self.names()["k_brake_open"], self.names()["k_brake_file_permission"]), ("1031", "0"))
        self.ids[32] = 1032
        self.brake.links["file_permission"], self.brake.engaged = 32, True
        h.tick()
        self.assertEqual(self.names()["k_brake_file_permission"], "1032")

    def test_with_nothing_stopped_the_one_on_demand_goes(self):
        self.put("k_brake_open", "k_brake_file_permission")
        h = self.stays()
        self.brake.frozen, self.brake.frozen_cg, self.brake.engaged, self.brake.attach_why = {}, {}, False, None
        h.brake = lambda: (self.brake, kbrake.Brake.ready(self.brake))
        h.tick()
        self.assertNotIn("k_brake_file_permission", self.names())

    def test_with_permission_nothing_is_left(self):
        for reason in kept.ALL_OFF:
            h = self.stays()
            h.tick()
            self.wrote.clear()
            self.assertEqual(h.leave(reason), [])
            self.assertEqual(self.names(), {}, reason)
            self.assertEqual(struct.unpack("<QQ", self.wrote[-1][2])[0], b.BEAT_RELEASED)
            kept.current.released = False

    def test_restarting_or_updating_leaves_it(self):
        for reason in (None, "package"):
            h = self.stays()
            h.tick()
            with mock.patch.object(b, "set_aside"):
                self.assertEqual(h.leave(reason), [])
            self.assertIn("k_brake_open", self.names(), reason)
            self.assertFalse(h.tick())       # ya se fue: no toca nada más
            kept.current.released = False

    def test_a_name_that_cannot_be_removed_is_told(self):
        h = self.stays()
        h.tick()
        with mock.patch.object(kept, "drop", side_effect=b.BpfError(errno.EPERM, "unlink")):
            self.assertIn("k_brake_open", h.leave("off"))

    def test_one_notice_with_everything(self):
        h = self.stays()
        got = {"denied": 5, "passed": 1, "rows": []}
        h.tick()
        h.left = {kept.MAPS: {"hb": os.open(os.devnull, os.O_RDONLY)}}
        with mock.patch.object(kept, "read_left", return_value=got):
            h.tick()
            h.tick()
        self.assertEqual(self.told, [got])

    def test_without_a_pinned_set_everything_as_before(self):
        self.sec.pinned = False
        h = self.stays()
        self.assertFalse(h.tick())
        self.assertEqual((h.leave(None), self.names(), h.status()["why"]), ([], {}, "no pinned set"))


class SeveralGates(Bpffs):
    """Un gate que se va antes de cargar lo suyo deja dos juegos: el suyo y el del anterior, que aún niega."""

    def setUp(self):
        super().setUp()
        self.beats, self.beat_to, self.deleted = {}, [], []
        for p in (mock.patch.object(kept, "shape_of", lambda name: (None, None, None)),
                  mock.patch.object(kept, "beat_of", lambda fd: self.beats.get(self.whose(fd), (self.ago(60), 5))),
                  mock.patch.object(kept, "sweep_out"), mock.patch.object(b, "set_aside"),
                  mock.patch.object(b, "map_update", lambda fd, k, v, *a: self.beat_to.append((self.whose(fd), k, v)))):
            p.start()
            self.addCleanup(p.stop)
        self.keeper.kc_mode = self.keeper.mg_mode = "enforce"

    @staticmethod
    def ago(seconds):
        return time.monotonic_ns() - int(seconds * SEC)

    @staticmethod
    def whose(fd):
        try:
            return os.pread(fd, 20, 0).decode("ascii")
        except OSError:
            return str(fd)

    def gate(self, n, cover=True, told=True, links=None):
        """El gate `n`, con su cuaderno (ids n01 a n05); sin `cover`, aún no ha cargado más que `links`."""
        k, book = self.keeper, bare()
        fds = {name: 1000 + n * 10 + i for i, name in enumerate(kept.MAP_NAMES, 1)}
        book.fds = {name: fds[name] for name in ("hb", "log", "heir")}
        self.ids.update({fd: n * 100 + fd % 10 for fd in fds.values()})
        kept.current = book
        k.kc = k.kc_ready = k.mg = k.mg_ready = None
        if cover:
            k.kc = k.kc_ready = mock.Mock(valuable=None, valuable_told=True)
            k.kc.kept_links.return_value = {"pin_unlink": 5000 + n}
            k.mg = k.mg_ready = mock.Mock(named={"load": 6000 + n}, frozen=False)
            k._accounts_set = True
            self.ids.update({5000 + n: 5000 + n, 6000 + n: 6000 + n})
        h = kept.Handover(k)
        self.addCleanup(h._forget_left)
        self.brake = mock.Mock(links=({"open": 7000 + n} if cover else {}) if links is None else links,
                               tgid_fd=fds["tgid"], cg_fd=fds["cg"])
        self.ids.update({fd: fd for fd in self.brake.links.values()})
        h.brake = lambda b_=self.brake: (b_, told)
        return h

    def two_in_a_row(self):
        one = self.gate(1)
        one.tick()
        one.leave(None)
        two = self.gate(2, cover=False, told=False, links={"open": 7002})
        two.tick()
        return two

    def test_the_maps_of_the_programs_that_still_deny_keep_their_names(self):
        self.two_in_a_row()
        got = self.names()
        self.assertEqual((got["k_guard_pin_unlink"], got["k_brake_open"]), ("5001", "7002"))
        self.assertEqual((got["k_m_hb"], got["k_m_heir"], got["k_m_1_hb"], got["k_m_1_heir"]), ("101", "103", "201", "203"))
        self.assertNotIn("k_m_tgid", got)        # el freno del segundo ya tiene lo que estaba parado, y lo que suelte

    def test_with_nothing_of_its_own_yet_it_leaves_no_maps(self):
        self.gate(1).tick()
        self.gate(2, cover=False, told=False).tick()
        self.assertEqual({n: i for n, i in self.names().items() if n.startswith("k_m_")},
                         {"k_m_hb": "101", "k_m_log": "102", "k_m_heir": "103", "k_m_tgid": "104", "k_m_cg": "105"})

    def test_the_third_joins_both_and_ends_with_the_usual_names(self):
        self.two_in_a_row().leave(None)
        self.beat_to.clear()
        three = self.gate(3)
        self.assertTrue(three.claim())
        me = b.ident_key(7, 9)
        self.assertEqual(sorted(who for who, k, _v in self.beat_to if k == me), ["103", "203"])
        self.assertFalse(three.lineage_waits())
        with mock.patch.object(kept, "read_left", side_effect=lambda fds, empty=False: {
                "denied": 2 if self.whose(fds["hb"]) == "101" else 3, "passed": 0, "rows": []}):
            three.tick()
        self.assertEqual([t["denied"] for t in self.told], [5])
        self.assertEqual(self.names(), {"k_guard_pin_unlink": "5003", "k_mod_load": "6003", "k_brake_open": "7003",
                                        "k_m_hb": "301", "k_m_log": "302", "k_m_heir": "303", "k_m_tgid": "304",
                                        "k_m_cg": "305"})
        self.assertEqual({n for n in self.sec.ids if n.startswith("k_m_")}, {"k_m_" + n for n in kept.MAP_NAMES})

    def test_what_was_stopped_is_taken_from_the_newest_first(self):
        self.gate(1).tick()
        self.put("k_m_1_tgid")
        with open(os.path.join(self.path, "k_m_1_tgid"), "w", encoding="ascii") as f:
            f.write("204")
        seen = []
        three = self.gate(3)
        self.brake.inherit.side_effect = lambda tgid, cg: seen.append(self.whose(tgid))
        three.tick()
        three.tick()
        self.assertEqual(seen, ["204", "104"])

    def test_what_is_told_while_they_stay_is_emptied(self):
        self.gate(1).tick()
        two, asked = self.gate(2, cover=False, told=False, links={"open": 7002}), []
        with mock.patch.object(kept, "read_left", lambda fds, empty=False: asked.append(empty)):
            two.tick()
            self.assertEqual(asked, [])
            two.heir_since -= kept.TELL_AFTER_S + 1
            two.tick()
        self.assertEqual(asked, [True])

    def test_what_expired_does_not_wait_for_the_same_to_be_loaded(self):
        self.two_in_a_row()
        self.beats = {"101": (self.ago(b.GATE_GRACE_S + 5), 5), "201": (self.ago(b.GATE_GRACE_S + 5), 5)}
        self.gate(3, cover=False, told=False, links={"open": 7003}).tick()
        self.assertEqual({n for n in self.names() if not n.startswith("k_m_")}, {"k_brake_open"})
        self.assertEqual(self.names()["k_m_hb"], "301")
        self.assertNotIn("k_m_1_hb", self.names())

    def test_too_many_sets_wait_until_everything_is_loaded(self):
        self.gate(1).tick()
        self.put(*(f"k_m_{n}_hb" for n in range(1, kept.MAX_SETS)))
        self.gate(2, cover=False, told=False, links={"open": 7002}).tick()
        self.assertEqual(self.names()["k_brake_open"], "7001")
        self.gate(3).tick()
        self.assertEqual((self.names()["k_brake_open"], self.names()["k_m_hb"]), ("7003", "301"))
        self.assertEqual(kept.map_sets(self.path), ["k_m_"])

    def test_a_map_left_under_two_names_is_read_once(self):
        for name, whose in (("k_m_hb", "7"), ("k_m_1_hb", "7"), ("k_m_2_hb", "8")):
            with open(os.path.join(self.path, name), "w", encoding="ascii") as f:
                f.write(whose)
        with mock.patch.object(b, "map_info", lambda fd: {"id": int(self.whose(fd)), "key": 4, "value": 16, "max": 2}):
            left = kept.open_left(self.path)
        self.assertEqual({j: sorted(got) for j, got in left.items()}, {"k_m_": ["hb"], "k_m_1_": [], "k_m_2_": ["hb"]})

    def test_a_set_with_no_room_asks_for_a_new_one_and_all_of_it_goes_there(self):
        self.keeper.ids_full = False
        h = self.gate(1)
        self.sec.guard_ids.side_effect = b.BpfError(errno.E2BIG, "map_update")
        self.assertFalse(h.tick())
        self.assertTrue(self.keeper.ids_full)
        self.assertEqual([n for n in os.listdir(self.path) if n.startswith("k_")], [])
        st = h.status()
        self.assertFalse(st["on"])
        self.assertTrue(kept.failing(st))
        path = os.path.join(self.root, "arx-sec-2")          # el Keeper ha hecho el conjunto nuevo
        os.mkdir(path)
        self.sec.path = self.path = path
        self.sec.guard_ids.side_effect = self.sec.ids.update
        self.assertTrue(h.claim())
        self.assertTrue(h.tick())
        self.assertTrue(h.status()["on"])
        self.assertFalse(kept.failing(h.status()))

    def test_what_the_previous_gate_left_asks_for_room_too(self):
        self.gate(1).tick()
        self.keeper.ids_full = False
        self.sec.guard_ids.side_effect = b.BpfError(errno.ENOSPC, "map_update")
        self.assertFalse(self.gate(2).claim())
        self.assertTrue(self.keeper.ids_full)

    def test_not_being_registered_yet_is_not_lack_of_room(self):
        self.keeper.ids_full = False
        h = self.gate(1)
        self.sec.guard_ids.side_effect = b.BpfError(errno.EPERM, "map_update")
        self.assertFalse(h.tick())
        self.assertFalse(self.keeper.ids_full)
        self.assertFalse(kept.failing(h.status()))

    def test_a_list_full_of_gates_that_are_gone_has_room_for_this_one(self):
        self.gate(1).tick()
        full, dropped = [True], []

        def update(fd, k, v, *a):
            if full[0] and self.whose(fd) == "103":
                raise b.BpfError(errno.E2BIG, "map_update")

        def delete(fd, k):
            dropped.append(k)
            full[0] = False
        with mock.patch.object(b, "map_update", update), mock.patch.object(b, "map_delete", delete), \
                mock.patch.object(b, "map_items", return_value={b"a" * 16: b"", b"b" * 16: b""}):
            self.assertTrue(self.gate(2).claim())
        self.assertEqual(dropped, [b"a" * 16, b"b" * 16])

    def test_whether_it_still_denies_and_making_it_stop_look_at_every_set(self):
        self.two_in_a_row()
        old = self.ago(b.GATE_GRACE_S + 5)
        for beats, want in (({"101": (old, 5), "201": (old, 5)}, False), ({"101": (old, 5)}, True),
                            ({"101": (b.BEAT_RELEASED, 0)}, True), ({"201": (old, 5)}, True)):
            self.beats = beats
            self.assertEqual(kept.still_denying(self.path), want, beats)
        self.beat_to.clear()
        self.assertTrue(kept.hush(self.path))
        self.assertEqual({(who, struct.unpack("<QQ", v)[0]) for who, _k, v in self.beat_to},
                         {("101", b.BEAT_RELEASED), ("201", b.BEAT_RELEASED)})

    def test_the_relay_keeps_beating_for_every_set_in_force(self):
        self.two_in_a_row()
        self.put("k_m_2_hb", "who", "occupied", "files")
        self.beats = {"0": (self.ago(b.GATE_GRACE_S + 5), 9)}        # ese caducó: latir por él lo haría negar otra vez
        hold = gaterelay.Hold(self.path)
        self.addCleanup(hold.close)
        with mock.patch.object(b, "gate_map_fd", return_value=None, create=True), \
                mock.patch.object(b, "timens_monotonic_offset_ns", return_value=0):
            hold.open()
            self.beat_to.clear()
            hold.beat()
            self.assertEqual([(who, struct.unpack("<QQ", v)[1]) for who, _k, v in self.beat_to], [("101", 5), ("201", 5)])
            self.beat_to.clear()
            hold.release_backend()
        self.assertEqual([(who, struct.unpack("<QQ", v)[0]) for who, _k, v in self.beat_to],
                         [("101", b.BEAT_RELEASED), ("201", b.BEAT_RELEASED)])

    def test_the_exit_does_not_wait_for_a_turn_half_way_in_another_thread(self):
        for reason in (None, "off"):
            h = self.gate(4)
            h.tick()
            busy, go, real = threading.Event(), threading.Event(), h._put

            def slow(*a, go=go, busy=busy, real=real):
                busy.set()
                go.wait(20)
                return real(*a)
            h._put, h.sig = slow, None
            t = threading.Thread(target=h.tick)
            t.start()
            self.assertTrue(busy.wait(20))
            self.beat_to.clear()
            began = time.monotonic()
            h.leave(reason)
            self.assertLess(time.monotonic() - began, kept.LEAVE_WAIT_S + 1.0)
            self.assertTrue(self.beat_to, reason)            # el latido de la salida, escrito igual
            go.set()
            t.join(20)
            self.assertEqual(bool(self.names()), reason is None)


class Links(Bpffs):
    def test_closing_does_not_wait_for_the_kernel(self):
        fds = [os.open(os.devnull, os.O_RDONLY) for _ in range(3)]
        self.ids.update({fd: fd for fd in fds})
        with mock.patch.object(b, "close_links") as slow:
            kept.let_go(fds, self.root)
        slow.assert_not_called()
        self.assertEqual(os.listdir(self.root), ["arx-sec-1"])
        for fd in fds:
            self.assertRaises(OSError, os.fstat, fd)

    def test_nothing_of_what_is_closed_stays_in_the_set(self):
        """Quien se va ya no está registrado en el conjunto: de ahí no puede quitar ningún nombre."""
        fds = [os.open(os.devnull, os.O_RDONLY) for _ in range(3)]
        self.ids.update({fd: fd for fd in fds})
        unlink = os.unlink

        def denied(name, **k):
            if os.path.dirname(name) == self.path:
                raise PermissionError(errno.EPERM, "no")
            unlink(name, **k)
        h, went = self.stays(), []
        h.claimed = self.path
        with mock.patch.object(b, "set_aside", went.append):
            h.leave("package")
        before = os.listdir(self.path)
        with mock.patch.object(os, "unlink", denied):
            went[0](fds)
        self.assertEqual((os.listdir(self.path), os.listdir(self.root)), (before, ["arx-sec-1"]))

    def test_what_a_gate_cut_short_left_half_way_is_removed(self):
        room = os.path.join(self.root, kept.OUT + "7-ab")
        os.mkdir(room)
        with open(os.path.join(room, "0"), "w", encoding="ascii"):
            pass
        self.assertTrue(self.stays().claim())
        self.assertEqual(os.listdir(self.root), ["arx-sec-1"])

    def test_without_a_place_they_are_closed_as_always(self):
        with mock.patch.object(b, "close_links") as slow:
            kept.let_go([91, 92], None)
        slow.assert_called_once_with([91, 92])

    def test_a_place_that_refuses_does_not_send_them_back_to_it(self):
        closed = []
        with mock.patch.object(b, "obj_pin", side_effect=PermissionError(errno.EPERM, "no")), \
                mock.patch.object(b, "_aside", lambda links: kept.let_go(links, self.root)), \
                mock.patch.object(b.os, "close", closed.append):
            b.close_fds([93], links=[91, 92])
        self.assertEqual((sorted(closed[:2]), closed[2:]), ([91, 92], [93]))

    def test_the_self_protection_goes_the_same_way(self):
        """Cerrados uno tras otro, sus enlaces eran más de un segundo de la parada."""
        guard = b.SelfGuard.__new__(b.SelfGuard)
        guard.fds, guard.links = [91], []
        guard._hooked(92)
        went, closed = [], []
        with mock.patch.object(b, "_aside", went.extend), mock.patch.object(b.os, "close", closed.append):
            guard.close()
            guard.close()
        self.assertEqual((went, closed, guard.fds, guard.links), ([92], [91], [], []))


class TheExitOfTheGate(unittest.TestCase):
    def test_updating_leaves_the_programs_and_not_what_a_service_never_did(self):
        for reason in (None, "package", "soft-reboot", "off"):
            keeper = mock.Mock()
            keeper.kept.leave.return_value = []
            gate._leave_kept(keeper, reason)
            keeper.kept.leave.assert_called_once_with(reason)
            self.assertEqual(keeper.kc.set_powers_on.called, reason in ("package", "soft-reboot"))

    def test_what_could_not_be_removed_is_said(self):
        keeper = mock.Mock()
        keeper.kept.leave.return_value = ["k_guard_x"]
        with mock.patch("builtins.print") as said:
            gate._leave_kept(keeper, "off")
        self.assertIn("k_guard_x", said.call_args[0][0])


    def test_coming_back_with_the_services_is_as_an_update(self):
        for reason in ("package", "soft-reboot"):
            for last, want in ((False, reason), (True, "alone")):
                keeper = mock.Mock()
                keeper._exit_reason.return_value, keeper.last_out.return_value = reason, last
                self.assertEqual(gate._why_it_goes(keeper), want)

    def test_the_folders_are_told_only_once_loaded(self):
        kc = kguard.KernelCover.__new__(kguard.KernelCover)
        for loaded, trees, want in ((None, [(1, 2)], False), (mock.Mock(), [(1, 2)], True), (None, [], True)):
            kc.valuable = loaded
            with mock.patch.object(kguard.KernelCover, "_set_valuable", return_value=None):
                kc.set_valuable(trees, 5, 60)
            self.assertEqual(kc.valuable_told, want)


class WhatWaitsForTheRegister(unittest.TestCase):
    """Lo que mantiene parado lo que Arx paró, cuando el gate aún no consta en el conjunto."""

    def rounds(self, error, n):
        g, now, tried = gate.Gate.__new__(gate.Gate), [1000.0], []
        g.root, g.still, g.still_why, g.still_lock = None, None, None, threading.Lock()
        g.observing, g._announce = lambda: False, lambda *a: None

        class Now:                              # sin hilo: cada vuelta acaba antes de la siguiente
            def __init__(self, target, **k):
                self.start = target

        def held(*a):
            tried.append(now[0])
            if error is not None and len(tried) <= n:
                raise error
            return mock.Mock()
        with mock.patch.object(resumeguard, "possible", lambda: None), mock.patch.object(resumeguard, "Held", held), \
                mock.patch.object(gate.threading, "Thread", Now), \
                mock.patch.object(gate.time, "monotonic", lambda: now[0]), mock.patch("builtins.print") as said:
            for _ in range(4000):
                g.still_sync()
                now[0] += 1
        return g, tried, said.call_count

    def test_it_is_tried_again_in_seconds_and_nothing_is_said(self):
        g, tried, said = self.rounds(config.NotYet("not registered"), 2)
        self.assertIsNotNone(g.still)
        self.assertEqual((len(tried), said), (3, 0))
        self.assertLess(tried[-1] - tried[0], 15)

    def test_what_goes_on_failing_is_said_once_and_tried_less_and_less(self):
        for error in (config.NotYet("not registered"), OSError(errno.EINVAL, "no")):
            g, tried, said = self.rounds(error, 99)
            self.assertIsNone(g.still)
            self.assertEqual(said, 1)
            self.assertLess(len(tried), 20)


class TheOneThatOnlyChecks(unittest.TestCase):
    def setUp(self):
        for d in (gate._ready_state, gate._vigil, selfprotect._unit_cache):      # as they were, for the next module
            p = mock.patch.dict(d)
            p.start()
            self.addCleanup(p.stop)
        gate._vigil["stop"] = threading.Event()

    def test_it_says_there_is_no_brake(self):
        """Sin freno que cargar, los programas del de un gate anterior se quitan en vez de esperar a caducar."""
        made = []

        class Stop(BaseException):
            pass

        def keeper(*a, **k):
            made.append(mock.Mock())
            return made[0]
        with mock.patch.object(gate, "_barriers", lambda: None), mock.patch.object(gate, "_open_kept", lambda: None), \
                mock.patch.object(selfprotect, "start_unit_cache", lambda: None), \
                mock.patch.object(selfprotect, "Keeper", keeper), \
                mock.patch.object(config, "set_in_force", side_effect=Stop):
            with self.assertRaises(Stop):
                gate._verifier_only({})
        self.assertEqual(made[0].kept.brake(), (None, True))

    def stopped(self, at):
        """La señal de systemd mientras `at` corre: lo que se le pidió al Keeper, en orden."""
        keeper = mock.Mock(taken_by=None)
        keeper.serve.return_value = True
        keeper._exit_reason.return_value, keeper.kept.leave.return_value, keeper.poll.return_value = None, [], []
        getattr(keeper, at).side_effect = lambda *a, **k: os.kill(os.getpid(), signal.SIGTERM)
        was = [(s, signal.getsignal(s)) for s in (signal.SIGTERM, signal.SIGINT)]
        try:
            with mock.patch.object(gate, "_barriers", lambda: None), mock.patch.object(gate, "_open_kept", lambda: None), \
                    mock.patch.object(gate, "_switches", lambda cfg: None), \
                    mock.patch.object(selfprotect, "start_unit_cache", lambda: None), \
                    mock.patch.object(selfprotect, "Keeper", lambda *a, **k: keeper), \
                    mock.patch.object(gate, "_limits_watch"), mock.patch.object(gate, "_drop_stale_gate_pins"), \
                    mock.patch.object(gate, "_append_events"), mock.patch.object(gate, "_beats", lambda k: False), \
                    mock.patch.object(gate, "_look_threads"), mock.patch.object(gate.tpmseal, "set_budget"), \
                    mock.patch.object(gate, "_sd_notify"), mock.patch.object(config, "set_in_force"), \
                    mock.patch.object(gate.stateseal, "hold"), mock.patch.object(gatesign, "Signer"), \
                    mock.patch("builtins.print"):
                self.assertEqual(gate._verifier_only({}), 0)
        finally:
            gate._drop_wake()
            for s, how in was:
                signal.signal(s, how)
        return [c[0] for c in keeper.mock_calls]

    def test_stopping_it_leaves_what_is_pinned_in_order(self):
        for at in ("sync", "check_runs"):           # a mitad del arranque y ya en marcha
            done = self.stopped(at)
            self.assertLess(done.index("kept.leave"), done.index("leave_secrets"))
            self.assertLess(done.index("leave_secrets"), done.index("sg.leaving"))
            self.assertLess(done.index("sg.leaving"), done.index("close"))

    def test_the_whole_gate_can_be_stopped_before_it_pins_anything(self):
        src = inspect.getsource(gate._run_service)
        at = [src.index(x) for x in ("_open_kept()", "_stop_on_signals(g)", "keeper.start_follow()", "keeper.sync()",
                                     "if _take_stop_signal(g):", "keeper.signer.note_held()")]
        self.assertEqual(at, sorted(at))


class ThePinsOfTheOthers(unittest.TestCase):
    def test_removing_them_is_checked_and_insisted_on(self):
        rounds = [["fs_a"], ["fs_a"], []]
        store = mock.Mock(base="/x")
        with mock.patch("arx.modules.kshield.PinStore", return_value=store), mock.patch("arx.modules.unithome.let_go"), \
                mock.patch.object(kept, "sweep_out"), \
                mock.patch.object(os, "listdir", side_effect=lambda p: rounds.pop(0)):
            self.assertEqual(kept.clear_pins(), [])
        self.assertEqual(store.clear.call_count, 3)

    def test_what_stays_is_told(self):
        with mock.patch("arx.modules.kshield.PinStore", return_value=mock.Mock(base="/x")), \
                mock.patch("arx.modules.unithome.let_go"), mock.patch.object(kept, "sweep_out"), \
                mock.patch.object(os, "listdir", return_value=["fs_a"]):
            self.assertEqual(kept.clear_pins(0.1), ["fs_a"])


class WhatIsTold(unittest.TestCase):
    GOT = {"denied": 7, "passed": 2, "rows": [
        {"cgroup": 5, "what": kept.MODULE, "denied": True, "uid": 0, "n": 4, "at_ns": 1},
        {"cgroup": 6, "what": kept.MODULE, "denied": True, "uid": 0, "n": 3, "at_ns": 2},
        {"cgroup": 9, "what": kept.POWER, "denied": False, "uid": 33, "n": 2, "at_ns": 3}]}

    def test_one_finding(self):
        f = kept.finding({**kept.rows_of(self.GOT, {5: "a.service", 6: "a.service"}), "at": 3})
        self.assertEqual((f["kind"], f["sev"]), ("kernel_kept", "med"))
        self.assertIn("a.service", f["detail"])
        self.assertIn("×7", f["detail"])
        self.assertIn("uid 33", f["detail"])

    def test_only_let_through_is_information(self):
        f = kept.finding({**kept.rows_of({**self.GOT, "denied": 0, "rows": self.GOT["rows"][2:]}, {}), "at": 3})
        self.assertEqual(f["sev"], "info")

    OWN = {"denied": 80, "passed": 0, "rows": [
        {"cgroup": 5, "what": kept.ASKED, "denied": True, "uid": 0, "n": 72, "at_ns": 1},
        {"cgroup": 5, "what": kept.BPF, "denied": True, "uid": 0, "n": 5, "at_ns": 1},
        {"cgroup": 6, "what": kept.ASKED, "denied": True, "uid": 0, "n": 3, "at_ns": 2}]}

    def test_arx_asking_for_its_own_objects_is_not_counted(self):
        got = kept.rows_of(self.OWN, {5: "arx.service"}, own={5: "arx.service"})
        self.assertEqual(got["denied"], 8)
        self.assertEqual([(r["who"], r["what"], r["n"]) for r in got["rows"]],
                         [("arx.service", kept.BPF, 5), ("uid 0", kept.ASKED, 3)])
        self.assertEqual(kept.rows_of(self.OWN, {})["denied"], 80)

    def test_the_gate_says_nothing_when_only_arx_asked(self):
        said = []
        keeper = mock.Mock(_event=lambda *a, **k: said.append((a, k)))
        only = {"denied": 72, "passed": 0, "rows": self.OWN["rows"][:1]}
        with mock.patch("arx.modules.gate._cgroup_names", return_value={}), \
                mock.patch("arx.modules.gate.own_cgroups", return_value={5: "arx.service"}):
            selfprotect.Keeper.kept_told(keeper, only)
            self.assertEqual(said, [])
            selfprotect.Keeper.kept_told(keeper, self.OWN)
        self.assertEqual(said[0][1]["denied"], 8)

    def test_the_services_of_arx_by_their_cgroup(self):
        from arx.modules import gate
        units = [("arx.slice/arx.service", "arx.service"), ("system.slice/cron.service", "cron.service"),
                 ("arx.slice/arx-gate.service", "arx-gate.service"), ("system.slice/arxiv.service", "arxiv.service")]
        ids = {"/r/" + p: mock.Mock(st_ino=n) for n, (p, _u) in enumerate(units, 1)}
        with mock.patch.object(gate.unitpath, "running", return_value=units), \
                mock.patch.object(selfprotect, "_cg_stat", lambda p, ns=True: ids[p]):
            self.assertEqual(gate.own_cgroups("/r"), {1: "arx.service", 3: "arx-gate.service"})

    def test_the_state_says_what_stays_or_why_not(self):
        yes = kept.describe({"on": True, "why": None, "hooks": 43, "seconds": 300, "modules": ["guard", "mod"]})
        self.assertIn("43", yes)
        self.assertIn("300", yes)
        no = [kept.describe({"on": False, "why": w}) for w in ("no maps", "no pinned set", "starting")]
        self.assertEqual(len(set(no)), 3)


if __name__ == "__main__":
    unittest.main()
