"""0.1.3 (A19) · La referencia que guarda el testigo, el reto de un solo uso y la comparación con el disco."""
import base64
import hashlib
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from arx.modules import coldaudit, coldref, witness  # noqa: E402
from test_030_witness import URL, Base  # noqa: E402

S = 10**9
F, D = stat.S_IFREG | 0o755, stat.S_IFDIR | 0o755


def view(at, end=None, files=None, dirs=None, **kw):
    return {"v": coldref.VERSION, "arx": "x", "mid": "m", "at": at, "end": end or at, "files": files or {}, "dirs": dirs or {}, "bad": {},
            "absent": [], "mounts": {}, **kw}


def f(sha, ctime, size=10, nr=7, mode=F, uid=0, gid=0):
    return ["f", sha, size, int(ctime * S), nr, mode, uid, gid]


class Judge(unittest.TestCase):
    """T0: primera vista; T0+60: la segunda. Todo lo de base es de hace un día."""
    T0 = 1_800_000_000

    def setUp(self):
        self.old = self.T0 - 86400
        self.dirs = {"/usr/bin": [int(self.old * S), 2]}
        self.files = {"/usr/bin/ls": f("a" * 64, self.old)}

    def judge(self, live1, live2=None, cold=None, dirs=None, cdirs=None, marked=True, before=(), **kw):
        v1 = view(self.T0, files=live1, dirs=dirs or self.dirs)
        v2 = view(self.T0 + 60, files=live1 if live2 is None else live2, dirs=kw.get("dirs2") or dirs or self.dirs)
        c = view(self.T0 + 30, files=self.files if cold is None else cold, dirs=cdirs or self.dirs)
        return coldref.judge(v1, v2, c, marked, before)

    def kinds(self, out):
        return {k: [(r["what"], r["path"]) for r in out[k]] for k in ("lies", "pending", "moving") if out[k]}

    def test_the_same_everywhere_is_nothing(self):
        out = self.judge(dict(self.files))
        self.assertEqual((self.kinds(out), out["skipped"], out["compared"]), ({}, {}, 1))

    def test_a_file_the_server_does_not_show_is_a_lie(self):
        cold = {**self.files, "/usr/bin/x": f("b" * 64, self.old)}
        self.assertEqual(self.kinds(self.judge(dict(self.files), cold=cold)), {"lies": [("hidden", "/usr/bin/x")]})

    def test_other_contents_with_the_same_date_are_a_lie(self):
        cold = {"/usr/bin/ls": f("b" * 64, self.old)}
        self.assertEqual(self.kinds(self.judge(dict(self.files), cold=cold)), {"lies": [("content", "/usr/bin/ls")]})

    def test_another_owner_with_the_same_date_is_a_lie(self):
        for own in ({"uid": 1000}, {"gid": 1000}, {"uid": 1 << 20}):
            out = self.judge(self.files, cold={"/usr/bin/ls": f("a" * 64, self.old, **own)})
            self.assertEqual(self.kinds(out), {"lies": [("content", "/usr/bin/ls")]}, own)

    def test_the_owner_against_the_reference(self):
        blind = []
        def since(a, b):
            return [r["what"] for r in coldref.since_ref(view(1, files={"/usr/bin/ls": a}), view(2, files={"/usr/bin/ls": b}), blind)]
        self.assertEqual(since(f("a" * 64, 1), f("a" * 64, 1)), [])
        for own in ({"uid": 1000}, {"gid": 1000}):
            self.assertEqual(since(f("a" * 64, 1), f("a" * 64, 1, **own)), ["changed"])
        self.assertEqual(blind, [])
        self.assertEqual(since(f(None, 1), f("a" * 64, 1)), [])               # sin uno de los resúmenes no está comparado
        self.assertEqual(blind, ["/usr/bin/ls"])

    def test_a_file_only_the_server_shows_is_a_lie_if_the_folder_did_not_change(self):
        live = {**self.files, "/usr/bin/x": f("b" * 64, self.old)}
        self.assertEqual(self.kinds(self.judge(live)), {"lies": [("ghost", "/usr/bin/x")]})

    def test_what_changed_between_the_views_is_not_a_lie(self):
        after = {"/usr/bin/ls": f("c" * 64, self.T0 + 20)}
        for cold in (self.files, after, {"/usr/bin/ls": f("d" * 64, self.T0 + 10)}):
            self.assertNotIn("lies", self.kinds(self.judge(dict(self.files), after, cold)))

    def test_what_the_disk_has_not_received_yet_is_not_a_lie(self):
        """El servidor lo tiene en memoria y al disco aún no ha llegado: escrito justo antes de la primera vista."""
        new = {"/usr/bin/ls": f("c" * 64, self.T0 - 5)}
        self.assertEqual(self.kinds(self.judge(new)), {"moving": [("content", "/usr/bin/ls")]})
        dirs = {"/usr/bin": [int((self.T0 - 5) * S), 2]}
        born = {**self.files, "/usr/bin/x": f("c" * 64, self.T0 - 5)}
        self.assertEqual(self.kinds(self.judge(born, dirs=dirs)), {"moving": [("ghost", "/usr/bin/x")]})
        self.assertEqual(self.kinds(self.judge({}, cold=self.files, dirs=dirs)), {"moving": [("hidden", "/usr/bin/ls")]})

    def test_a_late_disk_needs_two_audits(self):
        """Un cambio de hace horas que el disco no tiene: raro, pero no se afirma hasta que sale igual otra vez."""
        live = {"/usr/bin/ls": f("c" * 64, self.T0 - 7200)}
        out = self.judge(live)
        self.assertEqual(self.kinds(out), {"pending": [("content", "/usr/bin/ls")]})
        again = self.judge(live, before=[r["key"] for r in out["pending"]])
        self.assertEqual(self.kinds(again), {"lies": [("content", "/usr/bin/ls")]})

    def test_a_disk_ahead_of_the_server_is_a_lie(self):
        cold = {"/usr/bin/ls": f("b" * 64, self.T0 - 5)}
        self.assertEqual(self.kinds(self.judge(dict(self.files), cold=cold)), {"lies": [("content", "/usr/bin/ls")]})

    def test_without_the_mark_only_the_old_counts(self):
        recent = {"/usr/bin/ls": f("b" * 64, self.T0 - 600)}
        out = self.judge({"/usr/bin/ls": f("a" * 64, self.T0 - 600)}, cold=recent, marked=False)
        self.assertNotIn("lies", self.kinds(out))
        ahead = self.judge(dict(self.files), cold=recent, marked=False)       # una copia posterior a las vistas
        self.assertNotIn("lies", self.kinds(ahead))

    def test_what_is_mounted_on_top_and_what_was_not_read(self):
        live = {"/tmp": ["m", None, 0, 0, 1, D, 0, 0]}
        v = view(self.T0, files=live, dirs={"/": [0, 2]}, bad={"/tmp": "mount:tmpfs"})
        c = view(self.T0, files={"/tmp": ["d", None, 0, 0, 1, D, 0, 0]}, dirs={"/": [0, 2], "/tmp": [0, 1]})
        out = coldref.judge(v, v, c, True)
        self.assertEqual((self.kinds(out), out["skipped"], out["elsewhere"]), ({}, {}, {"/tmp": "mount:tmpfs"}))
        c["files"]["/tmp/x"] = f("a" * 64, self.old)                      # debajo de lo montado hay algo: se dice
        self.assertEqual(coldref.judge(v, v, c, True)["skipped"], {"/tmp": "mount:tmpfs"})
        big = {"/usr/bin/ls": ["f", None, 10, int(self.old * S), 7, F, 0, 0]}      # demasiado grande para resumirlo
        self.assertEqual(self.judge(big, cold=big)["skipped"], {"/usr/bin/ls": "unhashed"})


class Owners(unittest.TestCase):
    """El mismo disco visto con otros números de dueño."""
    MAP = {"uid": [[0, 100000, 1000], [1000, 5000, 1], [1001, 101001, 64535]], "gid": [[0, 100000, 65536]]}

    def seen(self, rows, own, disk=None):
        """(lo que no cuadra, lo que no se puede saber): `rows` es {ruta: ((uid, gid) que se ve, (uid, gid) del disco)}."""
        live = view(1, files={p: f("a" * 64, 1, uid=a[0], gid=a[1]) for p, (a, _b) in rows.items()}, owners=own)
        cold = view(1, files={p: f("a" * 64, 1, uid=b[0], gid=b[1]) for p, (_a, b) in rows.items()})
        got, unsure = coldref.on_disk(coldref._sane(live), cold)
        return [p for p, r in sorted(got["files"].items()) if not coldref._equal(r, cold["files"][p])], unsure

    def test_without_a_map_the_number_is_the_number(self):
        for own in ({}, {"map": None, "at": {"/": False}}, {"map": None, "at": {"/": False, "/usr/local": True}}):
            self.assertEqual(self.seen({"/a": ((0, 0), (0, 0)), "/b": ((0, 0), (1000, 0))}, own), (["/b"], []))

    def test_the_map_of_a_container(self):
        own = {"map": self.MAP, "at": {"/": False}}
        rows = {"/a": ((0, 0), (100000, 100000)), "/b": ((1000, 50), (5000, 100050)), "/c": ((1001, 0), (101001, 100000)),
                "/d": ((65534, 65534), (7, 8))}
        self.assertEqual(self.seen(rows, own), ([], ["/d"]))                   # el número solo lo sabe el disco
        for other in ((101000, 100000), (100000, 100001), (0, 100000)):
            self.assertEqual(self.seen({**rows, "/e": ((0, 0), other)}, own), (["/e"], ["/d"]), other)
        for there in (100000, 100005, 5000):                                   # esos sí se verían con su número
            self.assertEqual(self.seen({**rows, "/e": ((65534, 0), (there, 100000))}, own), (["/e"], ["/d"]), there)
        same = {p: (a, a) for p, (a, _b) in rows.items()}                      # el núcleo ya traduce al montar
        self.assertEqual(self.seen(same, own), ([], []))
        self.assertEqual(self.seen({**same, "/e": ((65534, 0), (7, 0))}, own), (["/e"], []))
        self.assertEqual(self.seen({**same, "/e": ((65534, 0), (100005, 0))}, own), ([], ["/e"]))

    def test_a_container_inside_another(self):
        own = {"map": {k: [[0, 100000, 65536]] for k in ("uid", "gid")}, "at": {"/": False}}
        rows = {f"/{i}": ((i % 2, 0), (300000 + i % 2, 300000)) for i in range(6)}
        rows["/n"] = ((65534, 0), (165534, 300000))
        self.assertEqual(self.seen(rows, own), ([], sorted(rows)))
        self.assertEqual(self.seen({**rows, "/x": ((0, 0), (300001, 300000))}, own)[0], ["/x"])
        alone = {"/n": ((65534, 65534), (5, 100005))}                          # nada con qué saber cuál de los mapas es
        self.assertEqual(self.seen(alone, own), ([], ["/n"]))

    def test_a_mount_with_its_own_map(self):
        own = {"map": None, "at": {"/": False, "/opt": True}}
        rows = {"/a": ((0, 0), (0, 0)), **{f"/opt/{i}": ((i, 0), (100000 + i, 100000)) for i in range(5)}}
        self.assertEqual(self.seen(rows, own), ([], []))
        self.assertEqual(self.seen({**rows, "/opt/x": ((0, 0), (100003, 100000))}, own), (["/opt/x"], []))
        self.assertEqual(self.seen({**rows, "/b": ((0, 0), (100000, 0))}, own), (["/b"], []))
        apart = {**rows, "/opt/x": ((1000, 0), (1000, 100000))}                # otro tramo del mapa, o no: se dice
        self.assertEqual(self.seen(apart, own), ([], ["/opt/x"]))
        self.assertEqual(self.seen({**apart, "/opt/y": ((1000, 0), (1001, 100000))}, own)[0], ["/opt/x", "/opt/y"])

    def test_what_does_not_have_its_shape(self):
        for own in ([1], {"at": 1}, {"at": {"/": 1}}, {"at": {}, "map": {"uid": [[0, 0]], "gid": []}}, {"at": {}, "map": {"uid": []}}):
            with self.assertRaises(ValueError):
                coldref._sane(view(1, owners=own))
        with self.assertRaises(ValueError):
            coldref._sane({**view(1), "v": 1})


class Digests(unittest.TestCase):
    TEXT = (b"root:$6$abc$defghijklmnop:1:2\nx:!:1\ny:!!$1$ab$cdef:3:$1$no$clave\n\nsolo\n:\nb:$6$0123456789abcdef$" + b"h" * 86 +
            b":5\nc:*\nd:tail")
    KEPT = (b"root:<key>:1:2\nx:!:1\ny:!!<key>:3:$1$no$clave\n\nsolo\n:\nb:$6$0123456789abcdef$" + b"h" * 86 + b":5\nc:*\nd:<key>")

    def test_wherever_the_pieces_are_cut(self):
        for n in (1, 2, 3, 7, 40, 1000):
            parts = [self.TEXT[i:i + n] for i in range(0, len(self.TEXT), n)]
            self.assertEqual(b"".join(coldref.without_keys(parts)), self.KEPT, n)

    def test_a_field_without_end_does_not_fill_the_memory(self):
        got = b"".join(coldref.without_keys(b"a" * (1 << 20) if i else b"root:" for i in range(5)))
        self.assertEqual(got, b"root:<key>")

    def test_what_will_not_be_read_in_time_is_left_soon(self):
        now = [0.0]
        def slow():
            for _ in range(1000):
                now[0] += 1
                yield b"x"
        with mock.patch.object(coldref.time, "monotonic", lambda: now[0]):
            with self.assertRaises(coldref.TooLong):
                list(coldref._in_time(slow(), 1000, 100))
            self.assertLess(now[0], coldref.TRY_S + 2)
            now[0] = 0
            self.assertEqual(len(list(coldref._in_time(slow(), 1000, 1001))), 1000)


class Views(Base):
    def setUp(self):
        super().setUp()
        self.root = self.d / "root"
        for p, t in (("usr/bin/ls", b"ls"), ("etc/passwd", b"root:x:0:0::/root:/bin/sh\n"), ("etc/machine-id", b"ab" * 16),
                     ("etc/shadow", b"root:$6$abc$defghijklmnop:1::::::\nx:!:1::::::\n"), ("etc/cron.d/a", b"* * * * * root a\n")):
            (self.root / p).parent.mkdir(parents=True, exist_ok=True)
            (self.root / p).write_bytes(t)
        self.hide: set[str] = set()
        # la raíz de aquí es una carpeta: lo que tenga montado la máquina (en un contenedor, un overlay en /) no es suyo
        for p in (mock.patch.object(coldref.Live, "mounts", return_value={}),
                  mock.patch.object(coldref.Live, "owners", return_value={}),
                  mock.patch.object(coldref, "_scan", self.scan), mock.patch.object(coldref, "MARGIN_S", 0),
                  mock.patch.object(witness, "_SOURCE", ["service"]), mock.patch.object(coldref, "_flush")):
            p.start()
            self.addCleanup(p.stop)

    def scan(self, ask):
        real = coldref.collect

        def lying(src, cache=None, **kw):
            v = real(src, cache, **kw)
            v["files"] = {p: r for p, r in v["files"].items() if p not in self.hide}
            return v
        with mock.patch.object(coldref, "collect", lying), mock.patch.object(coldref, "Live", lambda: self.live(str(self.root))):
            return coldref._answer(ask)

    live = staticmethod(coldref.Live)

    def quiet(self, name):
        for t in threading.enumerate():
            if t.name.startswith(name):
                t.join(20)

    def beat(self):
        witness.beat_once()
        self.quiet("arx-witness-audit")
        self.quiet("arx-coldref")


class Reference(Views):
    def test_one_of_another_format_is_made_again(self):
        self.pair()
        self.beat()
        coldref.refresh()
        st = coldref._read(coldref.STATE)
        self.assertEqual(st["trig"]["v"], coldref.VERSION)
        self.assertEqual(coldref._why({k: x for k, x in st["trig"].items() if k != "v"}, st["trig"]), "first")
        with self.assertRaises(ValueError):
            coldref.unpack(*coldref.pack({**view(1), "v": 1})[::-1])

    def test_it_is_sealed_first_and_arrives_by_differences(self):
        aid = self.pair()
        self.beat()
        d = coldref.refresh()
        for _ in range(3):
            self.beat()
        self.assertEqual(list(coldaudit.load(self.d / "w", aid)["sealed"]), [d])
        refs = coldaudit.load(self.d / "w", aid)["refs"]
        self.assertEqual([r["d"] for r in refs], [d])
        v = coldaudit.read(self.d / "w", aid, d)
        self.assertIn("/usr/bin/ls", v["files"])
        (self.root / "usr/bin/nuevo").write_bytes(b"n")
        e = coldref.refresh()
        self.assertNotEqual(e, d)
        self.assertLess(len(coldref._read(coldref.DELTA)["z"]), len(coldref._read(coldref.FULL)["z"]))
        for _ in range(3):
            self.beat()
        self.assertEqual([r["d"] for r in coldaudit.load(self.d / "w", aid)["refs"]], [d, e])
        self.assertIn("/usr/bin/nuevo", coldaudit.read(self.d / "w", aid, e)["files"])
        self.assertEqual(coldref.refresh(), e)                    # sin cambios: la misma, y no se apunta otra

    def test_one_that_is_not_sealed_is_not_taken(self):
        aid = self.pair()
        blob = coldref.pack(view(1.0))
        page = {"what": "ref", "id": None, "digest": blob[0], "base": None, "n": 1, "i": 0,
                "z": base64.b64encode(blob[1]).decode()}
        self.assertEqual(coldaudit.on_beat(self.d / "w", aid, page, 1.0)["got"]["i"], 0)
        with coldaudit.edit(self.d / "w", aid) as st:
            st["sealed"] = {blob[0]: 1.0}
        self.assertEqual(coldaudit.on_beat(self.d / "w", aid, page, 1.0)["got"]["i"], 1)
        self.quiet("arx-witness-audit")
        self.assertEqual(coldaudit.load(self.d / "w", aid)["refs"][0]["d"], blob[0])

    def test_what_does_not_match_its_digest_is_thrown_away_and_the_whole_one_asked(self):
        aid = self.pair()
        w = self.d / "w"
        with coldaudit.edit(w, aid) as st:
            st["sealed"] = {"a" * 64: 1.0}
        page = {"what": "ref", "id": None, "digest": "a" * 64, "base": None, "n": 1, "i": 0, "z": "AAAA"}
        coldaudit.on_beat(w, aid, page, 1.0)
        self.quiet("arx-witness-audit")
        self.assertEqual(coldaudit.on_beat(w, aid, page, 1.0)["got"]["i"], -1)
        for bad in ({**page, "n": 900}, {**page, "digest": "../x"}, {**page, "z": 3}, [], None):
            self.assertIsNone(coldaudit.on_beat(w, aid, bad, 1.0)["got"])

    def test_several_pages(self):
        aid = self.pair()
        with mock.patch.object(coldref, "PAGE", 400):
            d = coldref.refresh()
            for _ in range(4):
                self.beat()
        self.assertEqual([r["d"] for r in coldaudit.load(self.d / "w", aid)["refs"]], [d])

    def test_a_key_file_never_travels_as_something_to_guess(self):
        v = coldref.collect(coldref.Live(str(self.root)))
        self.assertNotEqual(v["files"]["/etc/shadow"][1], hashlib.sha256((self.root / "etc/shadow").read_bytes()).hexdigest())

    def test_an_old_witness_gets_nothing(self):
        self.pair()
        with mock.patch("arx.modules.witness_server.CAPS", ("kd2", "rekey")):
            self.beat()
            self.beat()
        self.assertFalse(coldref.wanted())
        self.assertIsNone(coldref.block(URL, witness._target_state(URL)))
        self.assertFalse(coldref.due())


class Big(Views):
    def look(self, **kw):
        return coldref.collect(self.live(str(self.root)), **kw)

    def test_whatever_its_size_it_has_its_digest_and_goes_last(self):
        low, order, real = [], [], self.live.hash
        def seen(me, path, st, until=None):
            order.append((path, until is not None, bool(low)))
            return real(me, path, st, until)
        with mock.patch.object(coldref, "BIG", 5), mock.patch.object(self.live, "hash", seen):
            v = self.look(low=lambda: low.append(1))
        small = coldref.collect(self.live(str(self.root)))
        self.assertEqual({p: r[:2] for p, r in v["files"].items()}, {p: r[:2] for p, r in small["files"].items()})
        self.assertTrue(v["files"]["/etc/shadow"][1])
        self.assertEqual(order[0], ("/usr/bin/ls", False, False))
        late = [p for p, timed, after in order if timed and after]
        self.assertEqual(late, sorted(late, key=lambda p: v["files"][p][2]))
        self.assertIn("/etc/shadow", late)
        self.assertEqual(len(low), 1)

    def test_what_does_not_fit_in_its_time_is_without_digest(self):
        with mock.patch.multiple(coldref, BIG=5, BIG_S=-1), \
                mock.patch.object(self.live, "hash", side_effect=lambda p, st, until=None: "a" if until is None else self.late()):
            v = self.look()
        self.assertEqual((v["files"]["/etc/shadow"][1], v["files"]["/usr/bin/ls"][1]), (None, "a"))
        self.assertIn("unhashed", coldref.judge(v, v, v, True)["skipped"].values())

    def late(self):
        raise coldref.TooLong("tarde")


class Challenge(Views):
    def test_each_one_is_answered_once(self):
        a, b, now = "a" * 32, "b" * 32, time.time()
        self.assertFalse(coldref.take(URL, a, 2, now))            # la segunda sin la primera
        self.assertTrue(coldref.take(URL, a, 1, now))
        self.assertFalse(coldref.take(URL, a, 1, now + 1))        # la misma, mientras se hace
        coldref.view_for(a, 1)
        self.assertFalse(coldref.take(URL, a, 1, now + 2))        # ya contestada
        self.assertFalse(coldref.take("https://otro:1", a, 2, now + 2))
        self.assertTrue(coldref.take(URL, a, 2, now + 2))
        coldref.view_for(a, 2)
        self.assertFalse(coldref.take(URL, b, 1, now + 3))        # demasiado seguida
        self.assertTrue(coldref.take(URL, b, 1, now + coldref.ASK_GAP_S + 5))
        self.assertFalse(coldref.take(URL, a, 1, now + 2 * coldref.ASK_GAP_S + 9))    # una vieja


class Pages(unittest.TestCase):
    """Una vista de varias páginas y un testigo que no avanza: se deja de mandar."""

    def beats(self, i, **more):
        z = "x" * (coldref.PAGE + 10)
        cur = {"cur": {"url": "u", "id": "r", "at": time.time(), "v1": {"digest": "dd", "z": z}}}
        with mock.patch.object(coldref, "_read", lambda n: cur if n == coldref.SERVED else {}):
            tst, out = {coldref.CAP: True}, []
            sent = coldref.block("u", tst)
            for _ in range(4):
                new, _more = coldref.moved_on(sent, tst, {"aud_got": {"d": "dd", "b": None, "i": i}, **more})
                tst = {**tst, **new, coldref.CAP: True}
                sent = coldref.block("u", tst)
                out.append(len(sent.get("z", "")))
        return out

    def test_a_view_that_does_not_advance_is_not_sent_again(self):
        self.assertEqual(self.beats(0), [0, 0, 0, 0])                       # aunque el testigo no diga qué pide
        self.assertEqual(self.beats(-1), [0, 0, 0, 0])
        self.assertEqual(self.beats(0, aud_ask=[None, None]), [0, 0, 0, 0])

    def test_one_that_advances_goes_on(self):
        self.assertTrue(self.beats(1, aud_ask=["r", 1])[0])


class Settled(unittest.TestCase):
    def test_xfs_is_given_its_turn(self):
        for xfs, want in ((True, [35.0]), (False, [])):
            slept = []
            with tempfile.TemporaryDirectory() as d, mock.patch.object(coldref, "_is_xfs", return_value=xfs), \
                    mock.patch.object(coldref, "_xfs_turn", return_value=35.0), \
                    mock.patch("ctypes.CDLL", return_value=mock.Mock(syncfs=mock.Mock(return_value=0))):
                coldref._flush((d,), sleep=slept.append)
            self.assertEqual(slept, want)

    def test_what_changed_while_looking_is_not_a_change_since_the_reference(self):
        t = 1_800_000_000

        def row(h, ct):
            return ["f", h, 3, int(ct * 1e9), 1, ["100755", 0, 0]]

        def view(r):
            return {"files": {"/usr/bin/a": r} if r else {}, "dirs": {"/usr/bin": [1, 1]}, "absent": [], "at": t}

        def during(*rows):
            return coldref.during("/usr/bin/a", *map(view, rows))
        old, new = row("a", t - 9000), row("b", t + 5)
        self.assertTrue(during(old, old, new))
        self.assertTrue(during(old, old, None))
        self.assertTrue(during(None, None, new))
        self.assertFalse(during(old, new, new))
        self.assertFalse(during(old, old, row("b", t - 9000)))


if __name__ == "__main__":
    unittest.main()
