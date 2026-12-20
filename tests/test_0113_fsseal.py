"""0.1.3 (prototipo de imposibles/07) · fsseal: el sello del registro con una llave por línea que avanza y se borra.

Lo que se prueba: el árbol de llaves (la frontera deriva lo de después y nada de antes; la semilla o una frontera
anterior derivan cualquier línea en DEPTH hashes), el estado reescrito en su sitio, que root con el estado de ahora no
rehace ninguna línea anterior (ni la de hace un instante), que quitar, insertar, reordenar, editar o cortar el final
se ve (este último, contra el testigo), y que la retención solo borra lo que su regla justifica con lo sellado.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import fsseal  # noqa: E402

SEED = bytes(range(32))
DAY = 86400.0


def chain(n, start_t=1_000_000.0, step=1.0, seed=SEED):
    s, seed = fsseal.Sealer.create("c1", seed=seed)
    lines = [s.seal({"kind": "incident", "n": i}, start_t + i * step) for i in range(n)]
    return s, seed, lines


class TheKeyTree(unittest.TestCase):
    def test_what_the_writer_uses_is_what_the_seed_derives(self):
        f, root = fsseal.Frontier.from_seed(SEED), fsseal.Frontier.from_seed(SEED)
        for i in range(300):
            self.assertEqual(f.key(), root.derive(i), i)
            f.advance()

    def test_after_a_line_nothing_derives_it_or_anything_before(self):
        f = fsseal.Frontier.from_seed(SEED)
        for _ in range(77):
            f.advance()
        self.assertEqual(f.first, 77)
        for i in range(77):
            self.assertIsNone(f.derive(i))
        self.assertTrue(all(s >= 77 for _h, s, _n in f.nodes))
        self.assertLessEqual(len(f.nodes), fsseal.DEPTH + 1)

    def test_seek_forward_only_and_cheap(self):
        f = fsseal.Frontier.from_seed(SEED)
        target = (1 << 30) + 12345
        f.seek(target)
        self.assertEqual(f.key(), fsseal.Frontier.from_seed(SEED).derive(target))
        self.assertLessEqual(len(f.nodes), fsseal.DEPTH + 1)
        with self.assertRaises(ValueError):
            f.seek(5)

    def test_a_later_frontier_verifies_what_comes_after(self):
        f = fsseal.Frontier.from_seed(SEED)
        f.seek(1000)
        later = fsseal.Frontier.loads(f.dumps())
        root = fsseal.Frontier.from_seed(SEED)
        for i in (1000, 1001, 4096, 1 << 33):
            self.assertEqual(later.derive(i), root.derive(i))
        self.assertIsNone(later.derive(999))

    def test_a_malformed_frontier_is_refused(self):
        good = fsseal.Frontier.from_seed(SEED).dumps()
        for bad in (good[:-1], b"\x02" + good[1:], bytes([1, fsseal.DEPTH + 1]) + good[2:]):
            with self.assertRaises((ValueError, IndexError)):
                fsseal.Frontier.loads(bad)


class TheStateOnDisk(unittest.TestCase):
    def test_rewritten_in_place_and_without_the_previous_key(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "fs.state")
            s, _seed = fsseal.Sealer.create("c1", path=path, seed=SEED)
            ino = os.stat(path).st_ino
            root = fsseal.Frontier.from_seed(SEED)
            for i in range(50):
                s.seal({"n": i}, 1_000_000.0 + i)
                with open(path, "rb") as f:
                    raw = f.read()
                self.assertNotIn(root.derive(i), raw)               # la llave de la línea ya sellada no está
                self.assertEqual(os.stat(path).st_ino, ino)          # el mismo fichero, reescrito en su sitio
                self.assertLess(len(raw), 2048)
            again = fsseal.Sealer.load(path)
            self.assertEqual((again.seq, again.head, again.chain_id), (50, s.head, "c1"))
            self.assertIsNone(again.frontier.derive(49))

    def test_the_state_says_its_line(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "fs.state")
            s, _ = fsseal.Sealer.create("c1", path=path, seed=SEED)
            s.seal({"n": 0}, 1.0)
            raw = bytearray(open(path, "rb").read())
            raw[5:13] = (7).to_bytes(8, "big")                   # otro número con la misma frontera
            open(path, "wb").write(raw)
            with self.assertRaises(ValueError):
                fsseal.Sealer.load(path)


class RootLaterCannotRewrite(unittest.TestCase):
    """Root en el instante t tiene el estado (la frontera de ahora): no rehace el sello de nada anterior."""

    def test_not_even_the_line_just_written(self):
        s, seed, lines = chain(20)
        stolen = fsseal.Frontier.loads(s.anchor())
        forged = dict(lines[-1], n="otra cosa")
        key = stolen.derive(19)
        self.assertIsNone(key)                                       # la llave de la línea 19 ya no existe
        # lo más que puede: sellar con la llave de la siguiente (la 20), y eso no verifica como 19
        forged["fs"] = dict(forged["fs"], mac=fsseal.mac_of(stolen.derive(20), forged))
        got = fsseal.verify([lines[:-1] + [forged]], anchor=fsseal.Frontier.from_seed(seed), now=2_000_000.0)
        self.assertIn("seal does not verify at 19", got["problems"])

    def test_root_can_only_add_after(self):
        s, seed, lines = chain(5)
        more = [s.seal({"n": "de root"}, 1_000_010.0)]               # con la frontera de ahora: una línea NUEVA
        got = fsseal.verify([lines + more], anchor=fsseal.Frontier.from_seed(seed), now=2_000_000.0)
        self.assertTrue(got["ok"], got)                              # válida, pero después: no cambia lo anterior


class TamperingShows(unittest.TestCase):
    def setUp(self):
        self.s, self.seed, self.lines = chain(30)
        self.anchor = fsseal.Frontier.from_seed(self.seed)

    def verify(self, lines, **kw):
        return fsseal.verify([lines], anchor=self.anchor, now=2_000_000.0, **kw)

    def test_intact(self):
        got = self.verify(self.lines)
        self.assertTrue(got["ok"], got)
        self.assertEqual((got["first"], got["last"]), (0, 29))

    def test_edited(self):
        lines = [dict(x) for x in self.lines]
        lines[10] = dict(lines[10], n=999)
        got = self.verify(lines)
        self.assertIn("seal does not verify at 10", got["problems"])
        self.assertIn("chain broken at 11", got["problems"])

    def test_removed_from_the_middle(self):
        got = self.verify(self.lines[:12] + self.lines[13:])
        self.assertIn("gap or reorder: expected 12, found 13", got["problems"])

    def test_reordered(self):
        lines = list(self.lines)
        lines[5], lines[6] = lines[6], lines[5]
        self.assertFalse(self.verify(lines)["ok"])

    def test_inserted(self):
        lines = list(self.lines)
        lines.insert(8, dict(self.lines[8], n="intrusa"))
        self.assertFalse(self.verify(lines)["ok"])

    def test_cut_at_the_end_shows_against_the_witness(self):
        w = fsseal.Witness(fsseal.Frontier.from_seed(self.seed).dumps(), "c1")
        for ln in self.lines:
            self.assertIsNone(w.receive(ln))
        got = fsseal.verify([self.lines[:25]], anchor=self.anchor, witness=w.known(), now=2_000_000.0)
        self.assertIn("truncated: the witness has up to 29, here up to 24", got["problems"])
        self.assertTrue(fsseal.verify([self.lines], witness=w.known(), now=2_000_000.0)["ok"])

    def test_another_history_shows_against_the_witness(self):
        w = fsseal.Witness(fsseal.Frontier.from_seed(self.seed).dumps(), "c1")
        for ln in self.lines:
            w.receive(ln)
        _s2, _seed2, other = chain(30, seed=bytes(32))
        got = fsseal.verify([other], witness=w.known(), now=2_000_000.0)
        self.assertIn("different history at 29 than the witness has", got["problems"])

    def test_times_that_lie(self):
        s, seed, lines = chain(3, start_t=1_000_000.0)
        late = s.seal({"n": "futuro"}, 9_000_000.0)
        got = fsseal.verify([lines + [late]], anchor=fsseal.Frontier.from_seed(seed), now=1_000_100.0)
        self.assertIn("time ahead of now at 3", got["problems"])
        back = s.seal({"n": "pasado"}, 100.0)
        got = fsseal.verify([lines + [late, back]], now=10_000_000.0)
        self.assertIn("time goes back at 4", got["problems"])


class TheWitness(unittest.TestCase):
    def test_it_takes_each_line_in_order_and_refuses_what_does_not_follow(self):
        s, seed = fsseal.Sealer.create("c1", seed=SEED)
        w = fsseal.Witness(fsseal.Frontier.from_seed(seed).dumps(), "c1")
        a, b = s.seal({"n": 1}, 1.0), s.seal({"n": 2}, 2.0)
        self.assertEqual(w.receive(b), "expected 0, got 1")
        self.assertIsNone(w.receive(a))
        self.assertEqual(w.receive(dict(b, n=3)), "seal does not verify")
        self.assertIsNone(w.receive(b))
        self.assertEqual(w.known()["seq"], 1)

    def test_paired_later_with_the_frontier_of_then(self):
        s, _seed = fsseal.Sealer.create("c1", seed=SEED)
        for i in range(10):
            s.seal({"n": i}, float(i))
        w = fsseal.Witness(s.anchor(), "c1", seq=s.seq, head=s.head)
        for i in range(10, 15):
            self.assertIsNone(w.receive(s.seal({"n": i}, float(i))))


class Retention(unittest.TestCase):
    """Lo apartado se borra solo cuando su última línea tiene más de RETAIN_S (o falta sitio), con una línea sellada
    que lo nombra; lo que la regla no justifica se ve desde dentro, sin testigo."""
    T0 = 1_000_000.0

    def setUp(self):
        self.d = tempfile.mkdtemp()
        sealer, self.seed = fsseal.Sealer.create("c1", path=os.path.join(self.d, "fs.state"), seed=SEED)
        self.log = fsseal.Log(os.path.join(self.d, "log"), sealer, rotate_bytes=10 ** 9, retain=30 * DAY,
                              cap=10 ** 9, fsync=False)
        self.t = self.T0
        for seg in range(4):                     # cuatro ficheros apartados, uno por semana
            for i in range(20):
                self.log.append({"kind": "incident", "seg": seg, "i": i}, self.t)
                self.t += 60
            self.log.rotate(self.t)
            self.t += 7 * DAY

    def tearDown(self):
        import shutil
        shutil.rmtree(self.d, True)

    def verify(self, now=None, **kw):
        return fsseal.verify(self.log.files(), anchor=fsseal.Frontier.from_seed(self.seed), now=now or self.t,
                             retain=30 * DAY, cap=kw.pop("cap", 10 ** 9), **kw)

    def test_young_files_stay(self):
        self.assertIsNone(self.log.retain_once(self.T0 + 10 * DAY))
        self.assertEqual(len(self.log.segments()), 4)

    def test_old_enough_goes_with_its_line_and_verifies(self):
        now = self.T0 + 45 * DAY
        gone = []
        while (ln := self.log.retain_once(now)) is not None:
            gone.append(ln)
        self.assertEqual([g["why"] for g in gone], ["age"] * 3)       # los tres de más de 30 días desde su final
        got = self.verify(now)
        self.assertTrue(got["ok"], got)
        self.assertGreater(got["first"], 0)

    def _drop_oldest(self, n):
        for name in self.log.segments()[:n]:
            os.unlink(os.path.join(self.log.dir, name))

    def test_root_removing_the_oldest_without_its_line(self):
        self._drop_oldest(1)
        got = self.verify()
        self.assertTrue(any("missing without their retention" in p for p in got["problems"]), got)

    def test_root_removing_a_young_file_and_writing_the_line_itself(self):
        """Root tiene la llave de ahora: escribe él las líneas de retención, pero la hora de la última línea de cada
        fichero está en su rotación, sellada con una llave que ya no existe."""
        rots = {name: self.log._rotation_of(name) for name in self.log.segments()[:3]}
        self._drop_oldest(3)
        for name, rot in rots.items():
            entry = {"kind": "fs_retain", "file": name, "first_seq": rot["first_seq"], "last_seq": rot["last_seq"],
                     "why": "age", "kept_bytes": 0}
            self.log._write(self.log.sealer.seal(entry, self.t))
        got = self.verify()
        self.assertTrue(any("removed before its time" in p for p in got["problems"]), got)

    def test_root_claiming_space(self):
        rot = self.log._rotation_of(self.log.segments()[0])
        self._drop_oldest(1)
        entry = {"kind": "fs_retain", "file": rot["file"], "first_seq": rot["first_seq"], "last_seq": rot["last_seq"],
                 "why": "cap", "kept_bytes": 10 ** 12}
        self.log._write(self.log.sealer.seal(entry, self.t))
        got = self.verify()
        self.assertTrue(any("for space that was not short" in p for p in got["problems"]), got)

    def test_root_removing_one_from_the_middle(self):
        os.unlink(os.path.join(self.log.dir, self.log.segments()[1]))
        got = self.verify()
        self.assertTrue(any(p.startswith("gap or reorder") for p in got["problems"]), got)

    def test_short_of_space_goes_earlier_and_says_why(self):
        self.log.cap = 1
        ln = self.log.retain_once(self.t)                                # el más viejo tiene 28 días: por sitio
        self.assertEqual(ln["why"], "cap")
        self.assertTrue(self.verify(self.t, cap=1)["ok"])

    def test_space_claimed_when_it_was_not_short(self):
        self.log.cap = 1
        self.log.retain_once(self.t)
        got = self.verify(self.t, cap=10 ** 9)                         # con el tope de verdad, no faltaba sitio
        self.assertTrue(any("for space that was not short" in p for p in got["problems"]), got)


class TheWitnessSeesTheWholeStory(unittest.TestCase):
    """Root borra TODO (también el fichero de ahora) y empieza uno con una rotación inventada para que la retención
    cuadre. Desde dentro ya no queda nada contra lo que comparar; el testigo, que vio cada línea, lo ve al llegar."""
    T0 = 1_000_000.0

    def setUp(self):
        self.d = tempfile.mkdtemp()
        sealer, seed = fsseal.Sealer.create("c1", path=os.path.join(self.d, "fs.state"), seed=SEED)
        self.w = fsseal.Witness(fsseal.Frontier.from_seed(seed).dumps(), "c1", retain=30 * DAY, cap=10 ** 9)
        self.log = fsseal.Log(os.path.join(self.d, "log"), sealer, rotate_bytes=10 ** 9, retain=30 * DAY,
                              cap=10 ** 9, fsync=False)
        self.t = self.T0
        for seg in range(3):
            for i in range(10):
                self.send(self.log.append({"kind": "incident", "seg": seg, "i": i}, self.t))
                self.t += 60
            self.log.rotate(self.t)
            for f in self.log.files()[-1:]:
                self.send(f[0])
            self.t += DAY

    def tearDown(self):
        import shutil
        shutil.rmtree(self.d, True)

    def send(self, line):
        self.assertIsNone(self.w.receive(line))

    def test_the_honest_story_passes(self):
        self.send(self.log.append({"kind": "incident", "n": "más"}, self.t))

    def test_a_wiped_log_with_an_invented_rotation(self):
        import shutil
        last = self.w.seq
        shutil.rmtree(self.log.dir)
        os.makedirs(self.log.dir)
        fake_rot = {"kind": "fs_rotate", "file": "seg-000000000000.jsonl", "bytes": 1, "sha256": "0" * 64,
                    "first_seq": 0, "last_seq": last, "first_t": 0.0, "last_t": self.T0 - 400 * DAY,
                    "last_head": self.w.known()["head"]}
        got = self.w.receive(self.log.sealer.seal(fake_rot, self.t))
        self.assertEqual(got, "rotation of seg-000000000000.jsonl commits a file that is not the one received")

    def test_a_young_file_retained_shows_when_the_line_arrives(self):
        name = self.log.segments()[0]
        rot = self.log._rotation_of(name)
        os.unlink(os.path.join(self.log.dir, name))
        entry = {"kind": "fs_retain", "file": name, "first_seq": rot["first_seq"], "last_seq": rot["last_seq"],
                 "why": "age", "kept_bytes": 0}
        line = self.log.sealer.seal(entry, self.t)
        self.assertEqual(self.w.receive(line), f"{name} removed before its time")


class Speed(unittest.TestCase):
    """El coste, para comparar con el ritmo de Arx (el señuelo expuesto a internet: 1.485 líneas en seis días; en un
    ataque, decenas por minuto). Sin fsync aquí (eso lo mide el banco del lab); los topes son holgados."""

    def test_sealing_and_verifying_are_cheap(self):
        s, seed = fsseal.Sealer.create("c1", seed=SEED)
        t0 = time.perf_counter()
        lines = [s.seal({"kind": "incident", "n": i, "detail": "x" * 200}, 1_000_000.0 + i) for i in range(2000)]
        seal_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        got = fsseal.verify([lines], anchor=fsseal.Frontier.from_seed(seed), now=2_000_000.0)
        verify_s = time.perf_counter() - t0
        self.assertTrue(got["ok"])
        self.assertLess(seal_s / 2000, 0.005)
        self.assertLess(verify_s / 2000, 0.005)

    def test_one_line_far_away_costs_depth_hashes(self):
        root = fsseal.Frontier.from_seed(SEED)
        t0 = time.perf_counter()
        for i in range(200):
            root.derive((1 << 39) + i * 7919)
        self.assertLess((time.perf_counter() - t0) / 200, 0.005)


if __name__ == "__main__":
    unittest.main()
