"""0.1.2 · la mitad del valor de autorización que guarda el TPM, nueva (rotar): en el otro número del TPM, con lo sellado
del gate sellado otra vez con el valor nuevo al lado de cada fichero, el valor nuevo a systemd con el otro nombre antes
de apuntarla, y después cada fichero a su sitio y fuera lo de antes. Contra un TPM 2.0 de verdad (swtpm, si está
instalado), cortado con SIGKILL en cada paso: el gate que vuelve en el mismo arranque (con lo que le devuelve systemd) y
el arranque siguiente (leyendo el TPM) tienen siempre una mitad que abre todo.
Corre con:  python3 scripts/run_tests.py -k tpm_rotacion
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import tpmseal  # noqa: E402
from _swtpm import _flush  # noqa: E402
from test_0112_tpm_una_lectura import _Halves  # noqa: E402


class _Rot(_Halves):
    """Una instalación con la mitad del TPM en uso y un fichero sellado con las dos mitades."""

    def setUp(self):
        super().setUp()
        self.assertEqual(tpmseal.half_start(), "created")
        self.blob = os.path.join(os.environ["ARX_STATE_DIR"], "prueba.blob")
        with open(self.blob, "wb") as f:
            f.write(tpmseal.seal("arx-prueba", b"lo de siempre"))
        self.first = tpmseal._half["auth"]
        self.first_handle = tpmseal.half_handle(tpmseal.half_record())

    def opens(self, auth=None):
        """¿Abre el fichero (con el valor de este proceso, o con `auth`) y da lo de siempre?"""
        prev = tpmseal._half["auth"]
        if auth is not None:
            tpmseal._half["auth"] = auth
        try:
            with open(self.blob, "rb") as f:
                return tpmseal.unseal("arx-prueba", f.read()) == b"lo de siempre"
        except (tpmseal.SealGone, tpmseal.HalfUnread):
            return False
        finally:
            tpmseal._half["auth"] = prev

    def rotate(self):
        """Lo que hace selfprotect.half_rotate, con este fichero."""
        new = tpmseal.half_rotate_begin([self.blob])
        with open(self.blob, "rb") as f:
            out = tpmseal.reseal_to("arx-prueba", f.read(), new)
        with open(str(self.blob) + tpmseal.ROTATING, "wb") as f:
            f.write(out)
        tpmseal.half_rotate_commit(new)
        tpmseal.half_rotate_recover([new])
        tpmseal.half_drop_other(tpmseal.half_handle(tpmseal.half_record()))
        return new

    def handles(self):
        with tpmseal._Tpm("swtpm") as t:
            return [h for h in tpmseal.HALF_INDEXES if tpmseal._half_readpublic(t, h) is not None]


class TheHalfRotates(_Rot):
    def test_after_it_the_new_one_opens_everything_and_the_old_one_is_gone(self):
        new = self.rotate()
        self.assertNotEqual(new, self.first)
        self.assertTrue(self.opens())
        self.assertFalse(self.opens(self.first), "con la de antes ya no abre")
        self.assertTrue(tpmseal.half_verified(new))
        self.assertTrue(tpmseal.half_record()["done"], "con la nueva, todo va con las dos mitades")
        other = tpmseal.half_handle(tpmseal.half_record())
        self.assertNotEqual(other, self.first_handle)
        self.assertEqual(self.handles(), [other], "el índice de antes, fuera")
        self.assertFalse([n for n in os.listdir(os.environ["ARX_STATE_DIR"]) if n.endswith(tpmseal.ROTATING)])
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertEqual(tpmseal._half["auth"], new)
        self.assertTrue(self.opens())

    def test_after_it_the_state_is_the_one_of_the_other_number(self):
        self.rotate()
        self.next_boot()
        self.assertEqual(tpmseal.half_lock_state(), "open", "solo está el del otro número")
        tpmseal.half_start()
        self.assertEqual(tpmseal.half_lock_state(), "locked")

    def test_twice_it_comes_back_to_the_first_number(self):
        self.rotate()
        self.rotate()
        self.assertEqual(tpmseal.half_handle(tpmseal.half_record()), self.first_handle)
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertTrue(self.opens())

    def test_the_new_index_is_closed_for_reading_from_before_it_is_written(self):
        self.rotate()
        self.assertEqual(tpmseal.half_read_once(tpmseal.half_handle(tpmseal.half_record()))[0], "locked")

    def test_closing_and_looking_and_removing_go_to_both_numbers(self):
        tpmseal.half_rotate_begin([self.blob])                              # los dos índices a la vez
        self.assertEqual(len(self.handles()), 2)
        self.next_boot()
        self.assertEqual(tpmseal.half_lock_state(), "open")
        self.assertEqual(tpmseal.half_lock(), "locked")
        self.assertEqual(tpmseal.half_lock_state(), "locked")
        self.assertTrue(tpmseal.half_remove())
        self.assertEqual(self.handles(), [])
        self.assertEqual(tpmseal.half_lock_state(), "absent")


CUT_SCRIPT = r"""
import os, signal, sys
sys.path[:0] = [os.environ["ARX_SRC"], os.environ["ARX_TESTS"]]
from arx import tpmseal
import _swtpm
class T: port = int(os.environ["SWTPM_PORT"])
enter, raw, leave = _swtpm._transport(T)
tpmseal._Tpm.__enter__, tpmseal._Tpm._raw, tpmseal._Tpm.__exit__ = enter, raw, leave
tpmseal._device = lambda: "swtpm"
tpmseal.available = lambda: True
tpmseal.HALF_NAMES = tpmseal.HALF_NAMES | {"arx-prueba"}
at, blob, stored = os.environ["CUT"], os.environ["BLOB"], os.environ["STORED"]
def kill(*a, **k):
    os.kill(os.getpid(), signal.SIGKILL)
tpmseal._half["auth"] = bytes.fromhex(os.environ["OLD"])
tpmseal._half["done"] = True
if at == "mid_begin":
    tpmseal._write_check = kill                 # el índice nuevo ya está; lo apuntado al lado, también
new = tpmseal.half_rotate_begin([blob])
if at == "begin":
    kill()
out = tpmseal.reseal_to("arx-prueba", open(blob, "rb").read(), new)
open(blob + tpmseal.ROTATING, "wb").write(out)
if at == "sealed":
    kill()
open(stored, "wb").write(new)                    # lo que guarda systemd con el otro nombre
if at == "stored":
    kill()
tpmseal.half_rotate_commit(new)
if at == "committed":
    kill()
tpmseal.half_rotate_recover([new])
if at == "finished":
    kill()
tpmseal.half_drop_other(tpmseal.half_handle(tpmseal.half_record()))
kill()
"""


class CutWithSIGKILLAtEachStepOfARotation(_Rot):
    """Cada paso cortado: el gate que vuelve en este arranque recibe de systemd la de antes y, si llegó a guardarla, la
    nueva; el arranque siguiente lee el TPM. En los dos, una sola mitad vale con lo apuntado, abre el testigo y el
    fichero, y de lo de al lado no queda nada."""

    def cut(self, at):
        d = os.environ["ARX_STATE_DIR"]
        stored = os.path.join(d, "stored.bin")
        env = {**os.environ, "SWTPM_PORT": str(self.tpm.port), "CUT": at, "BLOB": self.blob, "STORED": stored,
               "OLD": self.first.hex(),
               "ARX_SRC": os.path.join(os.path.dirname(__file__), "..", "src"), "ARX_TESTS": os.path.dirname(__file__)}
        r = subprocess.run([sys.executable, "-c", CUT_SCRIPT], env=env, capture_output=True, timeout=120)
        self.assertEqual(r.returncode, -9, r.stderr.decode(errors="replace")[-2000:])
        new = None
        if os.path.exists(stored):
            with open(stored, "rb") as f:
                new = f.read()
        return new

    def same_boot(self, new):
        """El gate que vuelve en este arranque: lo que devuelve systemd (la de antes, y la nueva si se guardó)."""
        tpmseal._half.update(auth=None, done=None)
        good, did = tpmseal.half_rotate_recover([self.first] + ([new] if new else []))
        if did:
            tpmseal.half_drop_other(tpmseal.half_handle(tpmseal.half_record()))   # como selfprotect._half_from_store
        self.assertIsNotNone(good)
        self.assertTrue(tpmseal.half_verified(good))
        self.assertTrue(self.opens(good))
        self.assertFalse([n for n in os.listdir(os.environ["ARX_STATE_DIR"]) if n.endswith(tpmseal.ROTATING)])
        return good

    def next_boot_reads_it(self, want):
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertEqual(tpmseal._half["auth"], want)
        self.assertTrue(self.opens())
        self.assertEqual(len(self.handles()), 1, "el otro índice, fuera")

    def test_before_sealing_it_stays_the_one_before(self):
        for at in ("mid_begin", "begin", "sealed"):
            with self.subTest(at=at):
                self.assertIsNone(self.cut(at))
                self.assertEqual(self.same_boot(None), self.first)
                self.next_boot_reads_it(self.first)

    def test_stored_before_noting_the_gate_that_comes_back_finishes_it(self):
        new = self.cut("stored")
        self.assertIsNotNone(new)
        self.assertEqual(self.same_boot(new), new)
        self.next_boot_reads_it(new)

    def test_stored_before_noting_the_next_boot_goes_back(self):
        """Sin el gate en medio (el servidor reiniciado), lo que se lee del TPM es lo apuntado: la de antes."""
        self.cut("stored")
        self.next_boot_reads_it(self.first)

    def test_noted_both_the_gate_that_comes_back_and_the_next_boot_go_on(self):
        for at in ("committed", "finished"):
            with self.subTest(at=at):
                new = self.cut(at)
                self.assertEqual(self.same_boot(new), new)
                self.next_boot_reads_it(new)
                self.first = new                            # la siguiente vuelta parte de esta
                with open(self.blob, "rb") as f:
                    self.assertTrue(tpmseal.unseal("arx-prueba", f.read()))

    def test_after_noting_the_next_boot_alone_goes_on(self):
        new = self.cut("committed")
        self.next_boot_reads_it(new)


class TheGateRotatesIt(_Rot):
    """selfprotect.half_rotate: el mismo orden (el valor nuevo a systemd antes de apuntarlo), y lo de antes fuera."""

    def setUp(self):
        super().setUp()
        from arx.modules import halfstore, selfprotect
        self.sp, self.hs = selfprotect, halfstore
        self.calls = []
        for p in (mock.patch.object(selfprotect, "_half_blobs", lambda: [("arx-prueba", __import__("pathlib").Path(self.blob))]),
                  mock.patch.object(halfstore, "keep", lambda v, n=halfstore.FDNAME: self.calls.append(("keep", n, v)) or True),
                  mock.patch.object(halfstore, "forget", lambda n=None: self.calls.append(("forget", n)) or True),
                  mock.patch.dict(selfprotect._PREPARED, {"half_fdname": halfstore.FDNAME}, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        real = tpmseal.half_rotate_commit

        def commit(auth):
            self.calls.append(("commit",))
            return real(auth)
        p = mock.patch.object(tpmseal, "half_rotate_commit", commit)
        p.start()
        self.addCleanup(p.stop)

    def test_the_new_value_goes_to_systemd_before_it_is_noted_and_the_old_one_after(self):
        self.assertTrue(self.sp.half_rotate())
        new = tpmseal._half["auth"]
        self.assertEqual(self.calls, [("keep", self.hs.FDNAMES[1], new), ("commit",), ("forget", self.hs.FDNAMES[0])])
        self.assertEqual(self.sp._PREPARED["half_fdname"], self.hs.FDNAMES[1])
        self.assertTrue(self.sp._PREPARED["half_kept"])
        self.assertTrue(self.opens())
        self.calls.clear()
        self.assertTrue(self.sp.half_rotate())
        self.assertEqual(self.calls[0][:2], ("keep", self.hs.FDNAMES[0]), "la siguiente vuelve al primer nombre")

    def test_if_it_fails_nothing_changes(self):
        with mock.patch.object(tpmseal, "reseal_to", mock.Mock(side_effect=tpmseal.SealGone("x"))):
            self.assertFalse(self.sp.half_rotate())
        self.assertEqual(tpmseal._half["auth"], self.first)
        self.assertEqual(tpmseal.half_handle(tpmseal.half_record()), self.first_handle)
        self.assertTrue(self.opens())
        self.assertFalse([n for n in os.listdir(os.environ["ARX_STATE_DIR"]) if n.endswith(tpmseal.ROTATING)])

    def test_without_the_value_before_what_was_sealed_stays_and_the_gate_can_seal_again(self):
        tpmseal._half.update(auth=None)
        self.assertTrue(self.sp.half_rotate())
        self.assertFalse(self.opens(), "lo sellado con la de antes no abre con ninguna")
        self.assertIsNotNone(tpmseal._half["auth"])
        self.assertEqual(tpmseal.unseal("arx-prueba", tpmseal.seal("arx-prueba", b"x")), b"x")

    def test_what_systemd_gives_back_after_a_cut_the_good_one_stays(self):
        new = tpmseal.half_rotate_begin([self.blob])
        with open(self.blob, "rb") as f:
            out = tpmseal.reseal_to("arx-prueba", f.read(), new)
        with open(self.blob + tpmseal.ROTATING, "wb") as f:
            f.write(out)
        tpmseal._half.update(auth=None)
        got = self.sp._half_from_store([(self.hs.FDNAMES[0], self.first), (self.hs.FDNAMES[1], new)])
        self.assertEqual(got, new, "guardada la nueva: se termina")
        self.assertIn(("forget", self.hs.FDNAMES[0]), self.calls)
        self.assertEqual(self.sp._PREPARED["half_fdname"], self.hs.FDNAMES[1])


class EveryPointOfThreeRotations(_Rot):
    """La primera, la segunda y la tercera rotación del gate (selfprotect.half_rotate), paradas en cada orden al TPM y en
    cada cambio del disco: el proceso cortado ahí (y vuelve el gate en el mismo arranque, o el servidor reiniciado), o el
    TPM callado una vez o desde ahí. Siempre abre todo el valor de antes o el nuevo, y al lado no queda nada."""

    FILES = ("replace", "rename", "fsync", "unlink")

    def setUp(self):
        super().setUp()
        from pathlib import Path
        from arx.modules import halfstore, selfprotect, tpmlock
        self.sp, self.hs = selfprotect, halfstore
        self.dir = Path(os.environ["ARX_STATE_DIR"])
        self.blob2 = str(self.dir / "otra.blob")
        with open(self.blob2, "wb") as f:
            f.write(tpmseal.seal("arx-prueba", b"lo de siempre"))
        self.keeps = True
        self.kept = Path(self.enterdir())

        def keep(v, n=halfstore.FDNAME):
            if self.keeps:
                (self.kept / n).write_bytes(v)
            return self.keeps

        def forget(n=None):
            for x in (n,) if n else halfstore.FDNAMES:
                (self.kept / x).unlink(missing_ok=True)
            return True
        for p in (mock.patch.object(selfprotect, "_half_blobs", lambda: [("arx-prueba", Path(self.blob)),
                                                                         ("arx-prueba", Path(self.blob2))]),
                  mock.patch.object(selfprotect, "_shut_to_me", lambda: False),
                  mock.patch.object(selfprotect, "_gate_unit_foreign", lambda: False),
                  mock.patch.object(tpmlock, "take", lambda: None), mock.patch.object(tpmlock, "present", lambda: False),
                  mock.patch.object(halfstore, "keep", keep), mock.patch.object(halfstore, "forget", forget),
                  mock.patch.object(halfstore, "take", lambda: [(n, (self.kept / n).read_bytes()) for n in halfstore.FDNAMES
                                                                if (self.kept / n).exists()]),
                  mock.patch.dict(selfprotect._PREPARED, {"half_fdname": halfstore.FDNAME}, clear=True)):
            p.start()
            self.addCleanup(p.stop)
        halfstore.keep(self.first)

    def enterdir(self):
        import tempfile
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        return d.name

    def rotate_until(self, n, act, once=False):
        """half_rotate, y en su paso `n` (contando desde 1) se hace `act`; con `once`, solo en ese. ¿Llegó a él?"""
        seen = [0]

        def step(real, tpm):
            def f(*a, **k):
                seen[0] += 1
                if seen[0] == n or (seen[0] > n and not once and tpm):
                    act(tpm)
                return real(*a, **k)
            return f
        with contextlib.ExitStack() as st:
            st.enter_context(mock.patch.object(tpmseal._Tpm, "_raw", step(tpmseal._Tpm._raw, True)))
            for name in self.FILES:
                st.enter_context(mock.patch.object(os, name, step(getattr(os, name), False)))
            self.rotated = self.sp.half_rotate()
        return seen[0] >= n

    def cut(self, n):
        """En un proceso hijo, muerto en su paso `n`. False si terminó antes de llegar a él."""
        pid = os.fork()
        if pid == 0:
            code = 1
            try:
                code = 9 if self.rotate_until(n, lambda tpm: os._exit(9)) else 0
            finally:
                os._exit(code)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        self.assertIn(code, (0, 9))
        _flush(self.tpm)
        return code == 9

    def whole(self, msg):
        for b in (self.blob, self.blob2):
            with open(b, "rb") as f:
                self.assertEqual(tpmseal.unseal("arx-prueba", f.read()), b"lo de siempre", msg)
        self.assertTrue(tpmseal.half_verified(tpmseal._half["auth"]), msg)
        self.assertEqual([p.name for p in self.dir.glob("*" + tpmseal.ROTATING)], [], msg)
        self.assertEqual(self.handles(), [tpmseal.half_handle(tpmseal.half_record())], msg)

    def gate(self, msg):
        tpmseal._half.update(auth=None, done=None, other=False)
        tpmseal._read.clear()
        self.sp._PREPARED.clear()
        out = self.sp.half_prepare()
        self.assertEqual(out["state"], "ok", (msg, out))
        self.whole(msg)

    def three(self, stop):
        for turn in (1, 2, 3):
            n = 1
            while stop(turn, n):
                n += 1
            self.assertGreater(n, 20, "los pasos de una rotación")

    def test_the_process_cut_and_the_gate_back_in_the_same_boot(self):
        def stop(turn, n):
            more = self.cut(n)
            self.gate(("mismo arranque", turn, n))
            return more
        self.three(stop)

    def test_the_process_cut_and_the_server_restarted(self):
        def stop(turn, n):
            more = self.cut(n)
            self.next_boot()
            for x in self.kept.iterdir():
                x.unlink()
            self.gate(("otro arranque", turn, n))
            return more
        self.three(stop)

    def silent(self, once):
        def mute(tpm):
            if tpm:
                raise tpmseal._mute_error()

        def stop(turn, n):
            now = tpmseal._half["auth"]
            more = self.rotate_until(n, mute, once)
            msg = ("callado", once, turn, n)
            self.assertEqual(self.rotated, tpmseal._half["auth"] != now, msg)
            tpmseal._busy["until"] = 0.0
            _flush(self.tpm)
            self.assertTrue(tpmseal.half_settle(tpmseal._half["auth"]), msg)     # al minuto (Keeper._half_settle_now)
            self.whole(msg)
            if n % 5 == 0:
                self.gate(msg)
            elif n % 5 == 1:
                self.next_boot()
                for x in self.kept.iterdir():
                    x.unlink()
                self.gate(msg)
            return more
        self.three(stop)

    def test_the_tpm_silent_once(self):
        self.silent(True)

    def test_the_tpm_silent_from_there_on(self):
        self.silent(False)

    def test_the_value_systemd_did_not_take_is_offered_again(self):
        self.keeps = False
        self.assertTrue(self.sp.half_rotate())
        new = tpmseal._half["auth"]
        self.assertFalse(self.sp._PREPARED["half_kept"])
        self.assertEqual(list(self.kept.iterdir()), [], "el de antes no se queda: ya no vale")
        k = self.sp.Keeper.__new__(self.sp.Keeper)
        k._trees_shut = lambda: False
        k._half_settle_now()
        self.assertFalse(self.sp._PREPARED["half_kept"])
        first, k._half_settle_at = k._half_settle_at, 0.0
        self.keeps = True
        k._half_settle_now()
        self.assertGreater(first, 0.0)
        self.assertTrue(self.sp._PREPARED["half_kept"])
        self.assertEqual([p.read_bytes() for p in self.kept.iterdir()], [new])
        self.gate("de vuelta en el mismo arranque")

    def test_only_the_value_of_before_in_systemd_says_nothing_of_the_index(self):
        old = tpmseal._half["auth"]
        self.assertTrue(self.sp.half_rotate())
        for x in self.kept.iterdir():
            x.unlink()
        self.hs.keep(old)
        tpmseal._half.update(auth=None, done=None)
        self.sp._PREPARED.clear()
        self.assertEqual(self.sp.half_prepare()["state"], "locked", "leído en este arranque: llega por el conjunto")
        self.assertEqual(list(self.kept.iterdir()), [])


class WhenTheGateRotatesIt(unittest.TestCase):
    """Al arrancar, con el índice apuntado sustituido o quitado según el TPM (no con un valor que no se comprueba); y
    con el gate en marcha, al dar por bueno algo nuevo que arrancó antes de leerla."""

    def prepare(self, **fake):
        from arx.modules import halfstore, selfprotect, tpmlock
        rotated = []
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(selfprotect, "_gate_unit_foreign", lambda: False), \
                mock.patch.object(halfstore, "take", lambda: fake.get("store", [])), \
                mock.patch.object(halfstore, "keep", lambda v, n=None: False), \
                mock.patch.object(tpmlock, "take", lambda: fake.get("map")), \
                mock.patch.object(tpmlock, "present", lambda: False), \
                mock.patch.object(tpmseal, "half_start", lambda move=True, create=True: fake.get("start", "ok")), \
                mock.patch.object(tpmseal, "half_verified", lambda a: False), \
                mock.patch.object(tpmseal, "half_rotate_recover", lambda c=(), move=True: (None, None)), \
                mock.patch.object(tpmseal, "half_auth", lambda d, h, n: b"x" * 32), \
                mock.patch.object(tpmseal, "_auth_value", lambda create=False: b"d" * 32), \
                mock.patch.object(tpmseal, "half_record", lambda: {}), \
                mock.patch.object(selfprotect, "half_rotate", lambda: rotated.append(1) or True), \
                mock.patch.dict(tpmseal._half, {"auth": None, "done": True}), \
                mock.patch.dict(selfprotect._PREPARED, {}, clear=True):
            out = selfprotect.half_prepare()
        return out, rotated

    def test_with_the_noted_index_replaced_or_gone_at_start(self):
        for state in ("replaced", "gone"):
            with self.subTest(state=state):
                out, rotated = self.prepare(start=state)
                self.assertEqual((out["state"], out.get("rotated"), rotated), (state, True, [1]))
                out, rotated = self.prepare(map=(state, None, None))
                self.assertEqual((out["state"], rotated), (state, [1]), "lo que leyó del TPM arx-tpm-lock")

    def test_not_for_a_value_that_does_not_check(self):
        out, rotated = self.prepare(map=("ok", b"h" * 32, b"n" * 34))
        self.assertEqual((out["state"], rotated), ("replaced", []))
        out, rotated = self.prepare(store=[("arx-tpm-half", b"v" * 32)])
        self.assertEqual((out["state"], rotated), ("replaced", []))
        for state in ("ok", "locked", "created"):
            with self.subTest(state=state):
                self.assertEqual(self.prepare(start=state)[1], [])


from _cuentas_fake import _Gate  # noqa: E402


class TheGateRotatesWhenItIsMadeTheUsual(_Gate):
    def test_something_new_made_the_usual_asks_for_it_and_each_round_does_it(self):
        from arx.modules import selfprotect
        selfprotect._PREPARED.update(half={"state": "ok"}, boot_before=["a.service", "nueva.service"])
        self.start()
        self.k.auth["boot_before"] = ["a.service"]
        self.k._boot_before_vouched()
        self.assertEqual(self.k._half_rotate_due, 0.0)
        done = []
        with mock.patch.object(selfprotect, "half_rotate", lambda: done.append(1) or len(done) > 1):
            self.k._half_rotate_now()
            self.assertGreater(self.k._half_rotate_due, time.monotonic(), "el TPM no contestó: otra vez al minuto")
            self.k._half_rotate_due = 0.0
            self.k._half_rotate_now()
        self.assertIsNone(self.k._half_rotate_due)
        self.assertEqual([e["action"] for e in self.k.events if e["action"] == "self_tpm_half_rotated"],
                         ["self_tpm_half_rotated"])
        self.assertEqual([x["sev"] for x in selfprotect.findings([{"at": 1.0, "action": "self_tpm_half_rotated"}])], ["info"])

    def test_the_same_list_made_the_usual_asks_for_nothing(self):
        from arx.modules import selfprotect
        selfprotect._PREPARED.update(half={"state": "ok"}, boot_before=["a.service"])
        self.start()
        self.k.auth["boot_before"] = ["a.service"]
        self.k._half_rotate_due = None
        self.k._boot_before_vouched()
        self.assertIsNone(self.k._half_rotate_due)

    def test_an_index_replaced_that_could_not_rotate_at_start_does_it_later(self):
        from arx.modules import selfprotect
        selfprotect._PREPARED["half"] = {"state": "replaced"}
        self.start()
        self.assertEqual(self.k._half_rotate_due, 0.0)
        self.k.close()
        selfprotect._PREPARED["half"] = {"state": "replaced", "rotated": True}
        self.start()
        self.assertIsNone(getattr(self.k, "_half_rotate_due", None))


class SystemdKeepsTwoNames(unittest.TestCase):
    def test_both_are_taken_and_each_is_forgotten_on_its_own(self):
        from arx.modules import halfstore
        sent = []
        with mock.patch.object(halfstore, "_notify", lambda payload, fds: sent.append(payload.decode()) or True):
            halfstore.forget(halfstore.FDNAMES[1])
            self.assertEqual(sent, [f"FDSTOREREMOVE=1\nFDNAME={halfstore.FDNAMES[1]}"])
            sent.clear()
            halfstore.forget()
            self.assertEqual(sent, [f"FDSTOREREMOVE=1\nFDNAME={n}" for n in halfstore.FDNAMES])
        self.assertEqual(halfstore.other(halfstore.FDNAMES[0]), halfstore.FDNAMES[1])
        self.assertEqual(halfstore.other(halfstore.FDNAMES[1]), halfstore.FDNAMES[0])
        env = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "3",
               "LISTEN_FDNAMES": f"otro:{halfstore.FDNAMES[1]}:{halfstore.FDNAMES[0]}"}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(halfstore.received(), [(halfstore.FDNAMES[1], 4), (halfstore.FDNAMES[0], 5)])

    def test_the_unit_keeps_two(self):
        from arx.modules import gate
        self.assertIn("FileDescriptorStoreMax=2", gate.unit_text("/usr/bin/arx"))


if __name__ == "__main__":
    unittest.main()
