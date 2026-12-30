"""0.1.2 · la mitad del valor de autorización que guarda el TPM: se lee una vez por arranque. Contra un TPM 2.0 de verdad
(swtpm, si está instalado):

· el índice se define siempre de nuevo, se escribe y se cierra para escribir (WRITEDEFINE);
· se cierra para leer antes de escribirlo; se lee y se cierra seguido: después nadie lo lee hasta el arranque siguiente;
· el TPM reiniciado lo deja leer otra vez; un PCR 7 cambiado (dbx, shim) no cambia nada;
· quien cierra si sigue abierto (la unidad de cierre, el gate o el guardián);
· el valor derivado depende de las dos mitades y del nombre del índice: otro índice en ese número da otro valor.
Corre con:  python3 scripts/run_tests.py -k tpm_una_lectura
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import tpmseal  # noqa: E402
from _swtpm import WithSwTPM, _flush  # noqa: E402


class TheTPMHalf(WithSwTPM):
    def attrs(self):
        with tpmseal._Tpm("swtpm") as t:
            return tpmseal._half_readpublic(t)[0]

    def test_created_it_is_written_and_closed_for_writing(self):
        h, name = tpmseal.half_create()
        a = self.attrs()
        self.assertEqual(a & tpmseal.HALF_ATTRS, tpmseal.HALF_ATTRS)
        self.assertTrue(a & tpmseal.NVA_WRITTEN and a & tpmseal.NVA_WRITELOCKED)
        self.assertEqual((len(h), len(name)), (32, 34))
        with self.assertRaises(tpmseal.TPMError):                       # ya no se reescribe
            with tpmseal._Tpm("swtpm") as t:
                t.run(tpmseal.CC_NV_WRITE, [tpmseal.TPM_RH_OWNER, tpmseal.HALF_INDEX], tpmseal._b2(b"x" * 32)
                      + b"\0\0", pw=True)

    def test_created_it_is_already_closed_for_reading(self):
        """Se cierra para leer antes de escribirla: nadie la lee desde que se escribe (quien la crea la tiene)."""
        h, name = tpmseal.half_create()
        self.assertTrue(self.attrs() & tpmseal.NVA_READLOCKED)
        self.assertEqual(tpmseal.half_read_once(), ("locked", None, name))

    def test_read_once_then_nobody_reads_it_until_the_tpm_starts_again(self):
        h, name = tpmseal.half_create()
        self.tpm.restart()
        self.assertEqual(tpmseal.half_read_once(), ("ok", h, name))
        self.assertTrue(self.attrs() & tpmseal.NVA_READLOCKED)
        self.assertEqual(tpmseal.half_read_once(), ("locked", None, name))
        self.tpm.restart()
        self.assertEqual(tpmseal.half_read_once(), ("ok", h, name))

    def test_a_changed_pcr7_does_not_matter(self):
        h, name = tpmseal.half_create()
        self.tpm.restart()
        self.pcr7_extend()
        self.assertEqual(tpmseal.half_read_once(), ("ok", h, name))

    def test_whoever_comes_closes_it_if_it_is_still_open(self):
        h, name = tpmseal.half_create()
        self.tpm.restart()
        self.assertEqual(tpmseal.half_lock(), "locked")
        self.assertEqual(tpmseal.half_read_once(), ("locked", None, name))
        self.assertEqual(tpmseal.half_lock(), "locked")                     # ya cerrado: nada que hacer

    def test_without_an_index_there_is_nothing(self):
        self.assertEqual(tpmseal.half_read_once(), ("absent", None, None))
        self.assertEqual(tpmseal.half_lock(), "absent")
        self.assertFalse(tpmseal.half_remove())

    def test_created_again_it_replaces_what_was_in_that_number(self):
        self.redefine(attrs=tpmseal.NVA_OWNERWRITE | tpmseal.NVA_AUTHREAD | tpmseal.NVA_NO_DA)
        h, name = tpmseal.half_create()
        self.tpm.restart()
        self.assertEqual(tpmseal.half_read_once(), ("ok", h, name))

    def test_another_index_in_that_number_gives_another_value(self):
        disk = os.urandom(32)
        h, name = tpmseal.half_create()
        want = tpmseal.half_auth(disk, h, name)
        proof = tpmseal.half_proof(want)
        self.tpm.restart()
        self.redefine(attrs=tpmseal.NVA_OWNERWRITE | tpmseal.NVA_AUTHREAD | tpmseal.NVA_NO_DA |
                      tpmseal.NVA_READ_STCLEAR)                              # otros atributos: otro nombre
        state, h2, name2 = tpmseal.half_read_once()
        self.assertEqual(state, "ok")
        self.assertNotEqual(name2, name)
        self.assertNotEqual(tpmseal.half_proof(tpmseal.half_auth(disk, h2, name2)), proof)
        self.tpm.restart()
        self.redefine(value=os.urandom(32))                                 # los mismos atributos, otro valor
        state, h3, name3 = tpmseal.half_read_once()
        self.assertEqual(name3, name)
        self.assertNotEqual(tpmseal.half_proof(tpmseal.half_auth(disk, h3, name3)), proof)

    def test_removed_it_is_gone(self):
        tpmseal.half_create()
        self.assertTrue(tpmseal.half_remove())
        self.assertEqual(tpmseal.half_read_once()[0], "absent")

    def test_the_clock_says_its_counts(self):
        c = tpmseal.read_clock()
        self.assertTrue(all(isinstance(c[k], int) for k in ("time", "clock", "resetCount", "restartCount")))


class _Halves(WithSwTPM):
    """Con su propio directorio de estado (la mitad del disco y lo apuntado del índice)."""

    def setUp(self):
        super().setUp()
        from unittest import mock
        from _core_fixture import _isolate
        _isolate(self)
        for p in (mock.patch.dict(tpmseal._half, {"auth": None, "done": None, "other": False}),
                  mock.patch.dict(tpmseal._read, clear=True),
                  mock.patch.object(tpmseal, "HALF_NAMES", tpmseal.HALF_NAMES | {"arx-prueba"}),
                  mock.patch.dict(tpmseal._state, {"available": True, "why": None, "at": 0.0}),
                  mock.patch.dict(tpmseal._busy, {"until": 0.0})):
            p.start()
            self.addCleanup(p.stop)

    def next_boot(self):
        """El servidor reiniciado: el TPM arranca otra vez, y el proceso no sabe nada de la mitad del TPM."""
        self.tpm.restart()
        tpmseal._half.update(auth=None, done=None, other=False)
        tpmseal._read.clear()


class StartingWithBothHalves(_Halves):
    def test_the_first_time_it_creates_the_index_and_notes_it(self):
        self.assertEqual(tpmseal.half_start(), "created")
        rec = tpmseal.half_record()
        self.assertEqual((len(bytes.fromhex(rec["name"])), rec["done"]), (34, False))
        self.assertIsNotNone(tpmseal._half["auth"])
        self.assertEqual(tpmseal.half_read_once()[0], "locked")             # cerrado antes de escribirla
        self.assertTrue(tpmseal.half_check_path().exists())

    def test_every_boot_after_it_reads_the_same_value_once(self):
        tpmseal.half_start()
        first = tpmseal._half["auth"]
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertEqual(tpmseal._half["auth"], first)
        tpmseal._half.update(auth=None)
        self.assertEqual(tpmseal.half_start(), "locked")                    # otro, en el mismo arranque: no

    def test_another_index_in_that_number_is_said_and_gives_nothing(self):
        tpmseal.half_start()
        for change in ({"attrs": tpmseal.NVA_OWNERWRITE | tpmseal.NVA_AUTHREAD | tpmseal.NVA_NO_DA |
                        tpmseal.NVA_READ_STCLEAR}, {"value": os.urandom(32)}):
            with self.subTest(change=sorted(change)):
                self.next_boot()
                self.redefine(**change)
                self.assertEqual(tpmseal.half_start(), "replaced")
                self.assertIsNone(tpmseal._half["auth"])

    def test_without_the_index_or_without_its_witness(self):
        tpmseal.half_start()
        self.next_boot()
        tpmseal.half_remove()
        self.assertEqual(tpmseal.half_start(), "gone")
        tpmseal._half.update(auth=None, done=None)
        os.unlink(tpmseal.half_record_path())
        tpmseal.half_start()                                                # otra vez, de nuevo
        self.next_boot()
        os.unlink(tpmseal.half_check_path())
        self.assertEqual(tpmseal.half_start(), "replaced")

    def test_what_is_sealed_with_both_halves_needs_them(self):
        tpmseal.half_start()
        blob = tpmseal.seal("arx-prueba", b"secreto")
        self.assertEqual(tpmseal.unseal("arx-prueba", blob), b"secreto")
        self.next_boot()
        with self.assertRaises(tpmseal.HalfUnread):                          # sin la mitad del TPM de este arranque
            tpmseal.unseal("arx-prueba", blob)
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertEqual(tpmseal.unseal("arx-prueba", blob), b"secreto")

    def test_migrated_the_disk_half_alone_opens_nothing_more(self):
        old = tpmseal.seal("arx-prueba", b"de antes")                       # con la mitad del disco sola
        tpmseal.half_start()
        new = tpmseal.reseal_halves("arx-prueba", old)
        self.assertEqual(tpmseal.unseal("arx-prueba", new), b"de antes")
        self.assertEqual(tpmseal.unseal("arx-prueba", old), b"de antes")    # mientras no está hecha, aún abre
        tpmseal.half_migrated()
        with self.assertRaises(tpmseal.SealGone):
            tpmseal.unseal("arx-prueba", old)
        self.assertTrue(tpmseal.half_record()["done"])
        tpmseal._half.update(auth=None)
        with self.assertRaises(tpmseal.HalfUnread):                          # ni se sella sin las dos
            tpmseal.seal("arx-prueba", b"x")

    def test_something_of_the_gate_is_not_sealed_with_the_disk_half_where_both_are_in_use(self):
        tpmseal.half_start()
        tpmseal._half.update(auth=None, done=None)                          # otro proceso: sin la mitad del TPM
        with self.assertRaises(tpmseal.HalfUnread):
            tpmseal.seal("arx-prueba", b"x")
        self.assertEqual(tpmseal.blob_auth(tpmseal.seal("arx-valuable-budget", b"x")), tpmseal.AUTH_DISK)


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
at = os.environ["CUT"]
def kill(*a, **k):
    os.kill(os.getpid(), signal.SIGKILL)
if at == "before_record":
    tpmseal._write_half_record = kill
tpmseal.half_start()
if at == "after_record":
    kill()
old = open(os.environ["OLD_BLOB"], "rb").read()
open(os.environ["NEW_BLOB"], "wb").write(tpmseal.reseal_halves("arx-prueba", old))
if at == "mid_reseal":
    kill()
tpmseal.half_migrated()
kill()
"""


class CutWithSIGKILLAtEachStep(_Halves):
    """La migración cortada con SIGKILL en cada paso, contra el TPM de verdad: el arranque siguiente (otro proceso)
    sigue, y lo sellado abre siempre con alguno de los dos valores."""

    def cut(self, at):
        import subprocess
        old = tpmseal.seal("arx-prueba", b"lo de siempre")                  # con la mitad del disco sola
        d = os.environ["ARX_STATE_DIR"]
        oldp, newp = os.path.join(d, "old.blob"), os.path.join(d, "new.blob")
        with open(oldp, "wb") as f:
            f.write(old)
        env = {**os.environ, "SWTPM_PORT": str(self.tpm.port), "CUT": at, "OLD_BLOB": oldp, "NEW_BLOB": newp,
               "ARX_SRC": os.path.join(os.path.dirname(__file__), "..", "src"), "ARX_TESTS": os.path.dirname(__file__)}
        r = subprocess.run([sys.executable, "-c", CUT_SCRIPT], env=env, capture_output=True, timeout=120)
        self.assertEqual(r.returncode, -9, r.stderr.decode(errors="replace")[-2000:])
        return old, newp

    def test_before_noting_the_index_it_starts_over(self):
        old, _ = self.cut("before_record")
        self.assertIsNone(tpmseal.half_record())
        self.assertEqual(tpmseal.half_start(), "created")
        self.assertEqual(tpmseal.unseal("arx-prueba", old), b"lo de siempre")

    def test_after_noting_the_index_the_next_boot_goes_on(self):
        old, _ = self.cut("after_record")
        self.assertEqual(tpmseal.half_read_once()[0], "locked")              # cerrado desde antes de escribirlo
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertEqual(tpmseal.unseal("arx-prueba", old), b"lo de siempre")

    def test_in_the_middle_of_resealing_both_open(self):
        old, newp = self.cut("mid_reseal")
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        self.assertFalse(tpmseal.half_record()["done"])
        with open(newp, "rb") as f:
            self.assertEqual(tpmseal.unseal("arx-prueba", f.read()), b"lo de siempre")
        self.assertEqual(tpmseal.unseal("arx-prueba", old), b"lo de siempre")

    def test_after_it_is_done_only_both_halves_open(self):
        old, newp = self.cut("after_done")
        self.next_boot()
        self.assertEqual(tpmseal.half_start(), "ok")
        with open(newp, "rb") as f:
            self.assertEqual(tpmseal.unseal("arx-prueba", f.read()), b"lo de siempre")
        with self.assertRaises(tpmseal.SealGone):
            tpmseal.unseal("arx-prueba", old)


class TheGateMovesWhatItSealsToBothHalves(_Halves):
    """Al arrancar el gate (prepare_gate): la llave de datos de los códigos, las llaves de sus estados y el llavero de
    los cebos, sellados con la mitad del disco, pasan a las dos mitades; con todo pasado, apuntado como hecho."""

    def setUp(self):
        super().setUp()
        from arx import config
        from arx.modules import canaryecho, selfprotect
        from unittest import mock
        p = mock.patch.object(selfprotect, "_half_create_here", lambda: self.on)
        self.on = True                       # la autoprotección, puesta
        p.start()
        self.addCleanup(p.stop)
        self.sp, self.d = selfprotect, config.state_dir()
        self.blobs = {selfprotect.TOTP_KEY_NAME: selfprotect._totp_key_path(),
                      canaryecho.RING: canaryecho._keys_path(),
                      selfprotect.GATE_SEAL: tpmseal._key_path(selfprotect.GATE_SEAL)}
        for name, path in self.blobs.items():
            path.write_bytes(tpmseal.seal(name, name.encode()))

    def kinds(self):
        return {n: tpmseal.blob_auth(p.read_bytes()) for n, p in self.blobs.items()}

    def test_everything_moves_and_is_noted_as_done(self):
        self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_DISK})
        got = self.sp.half_prepare()
        self.assertEqual(got, {"state": "created", "left": []})
        self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_HALVES})
        self.assertTrue(tpmseal.half_record()["done"])
        for n, path in self.blobs.items():
            self.assertEqual(tpmseal.unseal(n, path.read_bytes()), n.encode())
        self.next_boot()
        self.assertEqual(self.sp.half_prepare(), {"state": "ok"})

    def test_what_could_not_move_waits_and_the_old_still_opens(self):
        from unittest import mock
        from arx.modules import selfprotect
        real = tpmseal.reseal_halves

        def fails_once(name, blob):
            if name == selfprotect.GATE_SEAL:
                raise tpmseal.SealUnavailable("el TPM no contestó")
            return real(name, blob)
        with mock.patch.object(tpmseal, "reseal_halves", fails_once):
            got = self.sp.half_prepare()
        self.assertEqual(got["state"], "created")
        self.assertEqual(len(got["left"]), 1)
        self.assertFalse(tpmseal.half_record()["done"])
        self.assertEqual(self.kinds()[selfprotect.GATE_SEAL], tpmseal.AUTH_DISK)
        self.assertEqual(tpmseal.unseal(selfprotect.GATE_SEAL, self.blobs[selfprotect.GATE_SEAL].read_bytes()),
                         selfprotect.GATE_SEAL.encode())
        self.next_boot()
        self.assertEqual(self.sp.half_prepare(), {"state": "ok", "left": []})   # el arranque siguiente lo acaba
        self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_HALVES})


class WithTheProtectionOffTheDiskHalfOpensAgain(TheGateMovesWhatItSealsToBothHalves):
    """Al apagar la autoprotección, o con el permiso de quitar Arx o de bajar de versión, lo sellado vuelve a abrir con la
    mitad del disco sola (la de cualquier Arx que sella con el TPM), sin nada apuntado ni índice; un corte se termina."""

    test_everything_moves_and_is_noted_as_done = test_what_could_not_move_waits_and_the_old_still_opens = None

    def setUp(self):
        from unittest import mock
        super().setUp()
        self.sp._PREPARED.clear()
        self.addCleanup(self.sp._PREPARED.clear)
        self.forgotten = []
        from arx.modules import halfstore
        p = mock.patch.object(halfstore, "forget", lambda *a: self.forgotten.append(1) or True)
        p.start()
        self.addCleanup(p.stop)
        self.assertEqual(self.sp.half_prepare()["state"], "created")
        self.k = k = self.sp.Keeper.__new__(self.sp.Keeper)
        k.permits, k.half_state, self.prot = {}, "ok", True
        k.protected_now = lambda: self.prot
        k._trees_shut = lambda: False

    def opens_with_the_disk(self):
        self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_DISK})
        self.assertFalse(tpmseal.half_record_path().exists())
        self.assertFalse(tpmseal.half_check_path().exists())
        self.assertEqual(tpmseal.half_lock_state(), "absent")
        for _ in range(2):
            for n, path in self.blobs.items():
                self.assertEqual(tpmseal.unseal(n, path.read_bytes()), n.encode())
            self.next_boot()

    def test_it_goes_back_whole(self):
        self.assertTrue(self.sp.half_undo())
        self.assertIsNone(tpmseal._half["auth"])
        self.opens_with_the_disk()
        self.assertTrue(self.sp.half_undo(), "sin nada que deshacer, hecho")

    def test_cut_at_each_step_the_next_time_finishes_it(self):
        from unittest import mock
        real = {n: getattr(tpmseal, n) for n in ("half_undoing", "reseal_disk", "half_undone")}

        class Cut(BaseException):
            pass
        for step in ("half_undoing", "reseal_disk", "half_undone"):
            for after in (False, True):
                with self.subTest(step=step, after=after):
                    def cut(*a, f=real[step], after=after):
                        if after:
                            f(*a)
                        raise Cut
                    with mock.patch.object(tpmseal, step, cut), self.assertRaises(Cut):
                        self.sp.half_undo()
                    self.next_boot()
                    got = self.sp.half_prepare()["state"]
                    self.assertEqual(got, "created" if (step, after) == ("half_undone", True) else "ok")
                    self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_HALVES})
                    for n, path in self.blobs.items():
                        self.assertEqual(tpmseal.unseal(n, path.read_bytes()), n.encode())
        self.assertTrue(self.sp.half_undo())
        self.opens_with_the_disk()

    def test_with_the_tpm_busy_nothing_is_lost_and_it_is_tried_again(self):
        from unittest import mock

        def busy(name, blob):
            raise tpmseal.TPMError(0x922, "retry")
        self.prot = False
        with mock.patch.object(tpmseal, "reseal_disk", busy):
            self.k._half_follow()
        self.assertEqual((self.k.half_state, self.forgotten), ("ok", []))
        self.assertIsNotNone(tpmseal._half["auth"])
        self.assertTrue(tpmseal.half_record_path().exists())
        self.k._half_follow()                        # antes del minuto, no
        self.assertEqual(self.k.half_state, "ok")
        self.k._half_leave_at = 0.0
        self.k._half_follow()
        self.assertEqual((self.k.half_state, self.forgotten), ("unused", [1]))
        self.opens_with_the_disk()

    def test_a_permit_to_downgrade_and_its_end(self):
        import time as _t
        from arx import obstime
        self.k._half_at_start = lambda early, trusted=False: self.assertEqual(early, [])
        self.k._persist_if_changed = lambda *a, **k: None
        self.k.permits["downgrade"] = {"ts": _t.time(), "exp": _t.time() + 60}
        from unittest import mock
        with mock.patch.object(obstime, "alive", lambda p, ttl_max=None: p["exp"] > _t.time()):
            self.k._half_follow()
            self.assertEqual(self.k.half_state, "unused")
            self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_DISK})
            self.k._half_follow()
            self.assertIsNone(self.sp._PREPARED.get("half_held"))
            self.k.permits["downgrade"]["exp"] = 0.0
            self.k._half_follow()
        self.assertEqual(self.sp._PREPARED["half_held"], [])
        self.k._half_migrate_now()
        self.assertEqual(self.sp._PREPARED["half"]["state"], "created")
        self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_HALVES})

    def test_the_running_gate_says_it_advances_at_each_file(self):
        from unittest import mock
        beats = []
        self.k._trees_shut = lambda: False
        self.sp._PREPARED.update(half_held=None, half_unmigrated=True)
        self.k._half_migrate_at = 0.0
        with mock.patch.object(self.sp, "_advancing", lambda: beats.append(1)):
            self.k._half_migrate_now()
        self.assertEqual(len(beats), len(self.sp._half_blobs()))
        self.assertFalse(self.sp._PREPARED["half_unmigrated"])

    def test_with_the_trees_shut_it_waits(self):
        from unittest import mock
        with mock.patch.object(self.sp, "_shut_to_me", lambda: True):
            self.assertFalse(self.sp.half_undo())
        self.assertEqual(set(self.kinds().values()), {tpmseal.AUTH_HALVES})
        self.prot, self.k._trees_shut = False, lambda: True
        self.k._half_follow()
        self.assertEqual(self.k.half_state, "ok")

    def waits(self):
        from unittest import mock
        self.k._trees_shut = lambda: False
        waits = []
        with mock.patch.object(self.sp, "half_prepare", lambda held=None: {"state": "error"}):
            for _ in range(8):
                self.sp._PREPARED["half_held"], self.k._half_migrate_at = [], 0.0
                t = time.monotonic()
                self.k._half_migrate_now()
                waits.append(round(self.k._half_migrate_at - t))
        return waits

    def test_a_tpm_that_does_not_let_itself_be_used_is_asked_later_each_time(self):
        os.unlink(tpmseal.half_record_path())            # aún sin nada apuntado: solo falta empezar a usarla
        waits = self.waits()
        self.assertEqual(waits[:3], [120, 240, 480])
        self.assertEqual(waits[-1], 3600)

    def test_with_the_half_in_use_and_not_read_yet_it_is_asked_each_minute(self):
        self.assertEqual(set(self.waits()), {60})


class TheSetOfTheGateBeforeStillKeepsTheDiskHalf(_Halves):
    """Al actualizar, el gate nuevo arranca con la mitad del disco guardada aún por el conjunto del anterior: no es el TPM ni un
    fallo. Nada cambia en el disco, se vuelve a mirar enseguida y no gasta los intentos; pasado el relevo, se dice."""

    def setUp(self):
        from unittest import mock
        super().setUp()
        from arx.modules import selfprotect
        self.sp = selfprotect
        selfprotect._PREPARED.clear()
        self.addCleanup(selfprotect._PREPARED.clear)
        self.denied = False

        def opened(path, *a, **k):
            if self.denied and str(path) == str(tpmseal.auth_path()):
                raise PermissionError(1, "Operation not permitted", str(path))
            return open(path, *a, **k)
        for p in (mock.patch.object(tpmseal, "open", opened, create=True),
                  mock.patch.object(selfprotect, "_half_create_here", lambda: True)):
            p.start()
            self.addCleanup(p.stop)
        self.k = k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.started_mono, k.half_state = time.monotonic(), None
        k._trees_shut = lambda: False
        k._half_at_start = lambda early, trusted=False: setattr(k, "half_state", selfprotect._PREPARED["half"]["state"])

    def files(self):
        root = tpmseal.half_record_path().parent
        return {p.name: p.read_bytes() for p in root.iterdir() if p.is_file()}

    def doctor(self):
        from unittest import mock
        from arx.modules import doctor
        with mock.patch.object(doctor, "_tpm_of_the_gate", lambda: self.k._half_said()), \
                mock.patch.object(doctor, "_half_unit", lambda: None):
            return doctor.check_tpm_half({})

    def test_it_takes_over_as_soon_as_it_can(self):
        from arx.modules import doctor
        self.assertEqual(self.sp.half_prepare()["state"], "created")
        first = tpmseal._half["auth"]
        self.next_boot()
        self.denied, before = True, self.files()
        self.sp._PREPARED["half"] = got = self.sp.half_prepare()
        self.k.half_state = got["state"]
        self.assertEqual(got["state"], "denied")
        said = self.doctor()
        self.assertEqual(said["status"], doctor.OK)
        self.assertIn("gate anterior", said["detail"])
        for _ in range(3):
            self.k._half_migrate_at, t = 0.0, time.monotonic()
            self.k._half_migrate_now()
            self.assertLess(self.k._half_migrate_at - t, 5)
        self.assertEqual((self.files(), getattr(self.k, "_half_tries", 0)), (before, 0))
        self.denied, self.k._half_migrate_at = False, 0.0
        self.k._half_migrate_now()
        self.assertEqual((self.k.half_state, tpmseal._half["auth"]), ("ok", first))
        self.assertEqual(self.doctor()["status"], doctor.OK)

    def test_a_set_that_was_left_behind_is_told(self):
        from arx.modules import doctor
        self.sp.half_prepare()
        self.next_boot()
        self.denied = True
        self.sp._PREPARED["half"] = self.sp.half_prepare()
        self.k.started_mono -= 1000
        self.k._half_migrate_now()
        said = self.doctor()
        self.assertEqual((said["status"], self.k._half_tries), (doctor.WARN, 1))
        self.assertIn("reiniciar el servidor", said["detail"])


class ABusyTPMIsNotAReplacedIndex(_Halves):
    """El testigo con el TPM ocupado (TPM_RC_RETRY, al arrancar): se reintenta; si sigue sin contestar, error, nunca
    «replaced». Solo lo que no abre de verdad es «replaced»."""

    def setUp(self):
        super().setUp()
        from unittest import mock
        p = mock.patch.object(tpmseal, "CHECK_TRIES", (0.0, 0.0))
        p.start()
        self.addCleanup(p.stop)

    def busy(self, times):
        from unittest import mock
        real, n = tpmseal._unseal_tpm, [0]

        def flaky(name, body, auth=None):
            if name == tpmseal.HALF_CHECK_NAME and n[0] < times:
                n[0] += 1
                raise tpmseal.TPMError(0x922, "retry")                       # TPM_RC_RETRY
            return real(name, body, auth=auth)
        return mock.patch.object(tpmseal, "_unseal_tpm", flaky)

    def test_busy_a_moment_it_is_ok(self):
        tpmseal.half_start()
        self.next_boot()
        with self.busy(2):
            self.assertEqual(tpmseal.half_start(), "ok")

    def test_busy_all_the_time_it_is_an_error_not_replaced(self):
        from arx.modules import selfprotect
        tpmseal.half_start()
        self.next_boot()
        with self.busy(99):
            got = selfprotect.half_prepare()
        self.assertEqual(got["state"], "error")
        self.assertIsNone(tpmseal._half["auth"])


class TheIndexAndTheNoteReplacedTogether(_Halves):
    """Root con la mitad del disco (leída del disco en crudo) y el TPM a mano: quita el índice, pone uno suyo con una
    mitad que conoce y apunta su nombre y su prueba. El testigo no abre con ese valor: «replaced», y nada del gate se
    sella con él."""

    def test_it_is_replaced(self):
        tpmseal.half_start()
        tpmseal.half_migrated()
        self.next_boot()
        own = os.urandom(32)
        self.redefine(value=own)
        with tpmseal._Tpm("swtpm") as t:
            name = tpmseal._half_readpublic(t)[2]
        fake = tpmseal.half_auth(tpmseal._auth_value(create=False), own, name)
        tpmseal._write_half_record({"name": name.hex(), "proof": tpmseal.half_proof(fake), "done": True})
        self.assertEqual(tpmseal.half_start(), "replaced")
        self.assertIsNone(tpmseal._half["auth"])
        with self.assertRaises(tpmseal.HalfUnread):
            tpmseal.seal("arx-gate-auth", b"nuevo")


class EveryNameSealedIsClassified(unittest.TestCase):
    """Guardiana: todo nombre que el código sella con el TPM está en tpmseal.HALF_NAMES (lo del gate, con las dos
    mitades) o en tpmseal.DISK_NAMES (lo demás, con la del disco). Uno nuevo sin clasificar, falla."""

    def test_none_is_left(self):
        import ast
        import pathlib
        from arx.modules import canaryecho, selfprotect, smbprobe, vbudget
        known = {"GATE_SEAL": selfprotect.GATE_SEAL, "TOTP_KEY_NAME": selfprotect.TOTP_KEY_NAME,
                 "RECORD_SEAL": smbprobe.RECORD_SEAL, "CG2_SEAL": selfprotect.CG2_SEAL,
                 "RING": canaryecho.RING, "RING_NAME": canaryecho.RING, "SEAL": vbudget.SEAL,
                 "HALF_RECORD_NAME": tpmseal.HALF_RECORD_NAME, "HALF_CHECK_NAME": tpmseal.HALF_CHECK_NAME}
        calls = ("seal", "unseal", "state_seal", "state_open", "_state_key", "reseal_halves", "reseal_disk")
        loose = []
        root = pathlib.Path(__file__).resolve().parent.parent / "src" / "arx"
        for f in root.rglob("*.py"):
            for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
                if not (isinstance(n, ast.Call) and n.args):
                    continue
                fn = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", None)
                owner = getattr(n.func.value, "id", None) if isinstance(n.func, ast.Attribute) else None
                if fn not in calls or owner not in ("tpmseal", "tpm") and not (owner is None and f.name == "tpmseal.py"):
                    continue
                a = n.args[0]
                name = a.value if isinstance(a, ast.Constant) else known.get(getattr(a, "id", None) or
                                                                             getattr(a, "attr", ""))
                if isinstance(a, ast.Name) and a.id in ("name", "n"):
                    continue                    # el nombre que pasa quien llama (tpmseal por dentro)
                if not isinstance(name, str):
                    loose.append(f"{f.name}:{n.lineno}")
                elif name not in tpmseal.HALF_NAMES | tpmseal.DISK_NAMES:
                    loose.append(f"{f.name}:{n.lineno} {name}")
        self.assertEqual(loose, [])


from _cuentas_fake import _Gate  # noqa: E402


class TheGateSaysWhatTheTPMHalfGave(_Gate):
    """Lo que dio la mitad del TPM al arrancar (prepare_gate), en el gate: otro índice o ninguno, crítico y del disco
    solo lo que no afloja; ya leída en este arranque sin llegar por el relevo, crítico una vez y el gate sigue con lo
    que tiene en vigor; lo demás (sin TPM, el TPM sin contestar), como siempre."""

    def start_with(self, state):
        from arx.modules import selfprotect
        selfprotect._PREPARED["half"] = {"state": state}
        self.start()
        return [e for e in self.k.events if e["action"] == "self_tpm_half"]

    def test_another_index_or_none_is_critical_and_strict(self):
        from arx.modules import selfprotect
        for state in ("replaced", "gone"):
            with self.subTest(state=state):
                ev = self.start_with(state)
                self.assertEqual([e["state"] for e in ev], [state])
                self.assertTrue(self.k._state_unverified)
                found = selfprotect.findings(ev)
                self.assertEqual([x["sev"] for x in found], ["crit"])
                self.assertIn("sudo arx account recover mperez", found[0]["why"])

    def test_already_read_in_this_boot_it_says_the_two_ways_and_goes_on(self):
        from arx.modules import selfprotect
        ev = self.start_with("locked")
        self.assertFalse(self.k._state_unverified)
        found = selfprotect.findings(ev)
        self.assertEqual([x["sev"] for x in found], ["crit"])
        self.assertIn("reinicia el servidor", found[0]["why"])
        self.assertIn("llave de seguridad", found[0]["why"])

    def this_boot(self, boot="este-arranque"):
        from unittest import mock
        from arx.modules import selfprotect
        p = mock.patch.object(selfprotect, "_boot_id", lambda: boot)
        p.start()
        self.addCleanup(p.stop)

    def test_the_early_map_twice_in_a_boot_is_critical(self):
        from arx.modules import selfprotect
        self.this_boot()
        selfprotect._PREPARED["half"] = {"state": "ok", "from": "map"}
        self.start()
        self.assertEqual([e for e in self.k.events if e["action"] == "self_tpm_half"], [])
        self.k.close()
        ev = self.start_with_from("ok", "map")
        self.assertEqual([e["state"] for e in ev], ["again"])
        found = selfprotect.findings(ev)
        self.assertEqual([x["sev"] for x in found], ["crit"])
        self.assertIn("arx-tpm-lock", found[0]["detail"])
        self.k.close()
        self.assertEqual(self.start_with_from("ok", "store"), [], "por systemd, sin mapa: lo de siempre")
        self.k.close()
        self.assertEqual([e["state"] for e in self.start_with_from("ok", "store+map")], ["again"])

    def test_in_another_boot_the_map_is_the_usual(self):
        from unittest import mock
        from arx.modules import selfprotect
        self.this_boot()
        selfprotect._PREPARED["half"] = {"state": "ok", "from": "map"}
        self.start()
        self.k.close()
        with mock.patch.object(selfprotect, "_boot_id", lambda: "otro-arranque"):
            self.assertEqual(self.start_with_from("ok", "map"), [])

    def test_an_anchor_from_a_state_that_cannot_be_checked_is_not_taken(self):
        from unittest import mock
        from arx.modules import selfprotect
        self.this_boot()
        selfprotect._PREPARED["half"] = {"state": "ok", "from": "store"}
        self.start()
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("forged", {**d, "half_map_boot": "este-arranque"})):
            self.assertEqual(self.start_with_from("ok", "map"), [])

    def test_without_a_boot_id_there_is_no_anchor(self):
        from arx.modules import selfprotect
        self.this_boot(None)
        selfprotect._PREPARED["half"] = {"state": "ok", "from": "map"}
        self.start()
        self.k.close()
        self.assertEqual(self.start_with_from("ok", "map"), [], "None no es este arranque")

    def start_with_from(self, state, came):
        from arx.modules import selfprotect
        selfprotect._PREPARED["half"] = {"state": state, "from": came}
        self.start()
        return [e for e in self.k.events if e["action"] == "self_tpm_half"]

    def test_the_gate_says_where_its_half_came_from(self):
        from arx.modules import selfprotect
        selfprotect._PREPARED.update(half={"state": "ok", "from": "store"}, half_kept=True)
        self.start()
        self.assertEqual(self.k._half_said(), {"state": "ok", "from": "store", "kept": True, "waiting": False})
        self.assertEqual(self.ask({"op": "status"})["tpm_half"]["from"], "store")

    def test_without_a_tpm_or_with_it_silent_nothing_new(self):
        for state in ("none", "error", "denied", "ok", "created", None):
            with self.subTest(state=state):
                self.assertEqual(self.start_with(state), [])
                self.assertFalse(self.k._state_unverified)


class TheGateNotesWhatStartedBeforeTheEarlyRead(_Gate):
    """Lo que arrancó en este arranque antes de llegar a sysinit.target (antes de que arx-tpm-lock cierre el índice):
    la primera vez se sella callado; algo que no arrancaba antes es crítico y del disco solo lo que no afloja, hasta que
    una cuenta rehace lo que el gate guarda (sus códigos, o los abandona); entonces queda como lo de siempre."""

    def start_with(self, before, killed=False):
        from arx.modules import selfprotect
        if self.k is not None and not killed:
            self.k.close()
        early = selfprotect._PREPARED.get("boot_early")   # lo de _early: es de la prueba, no del arranque anterior
        selfprotect._PREPARED.clear()
        selfprotect._PREPARED.update(half={"state": "ok"}, boot_before=before, boot_early=early)
        self.start()
        return [e for e in self.k.events if e["action"] == "self_boot_before"]

    def test_the_first_list_is_sealed_without_a_word_and_a_new_unit_is_critical(self):
        from arx.modules import selfprotect
        self.assertEqual(self.start_with(["cryptsetup.target", "systemd-udevd.service"]), [])
        self.assertFalse(self.k._state_unverified)
        self.assertEqual(self.start_with(["systemd-udevd.service"]), [])         # menos, o lo mismo: nada
        self.assertFalse(self.k._state_unverified)
        ev = self.start_with(["cryptsetup.target", "systemd-udevd.service", "lee-pronto.service"])
        self.assertEqual([e["units"] for e in ev], [["lee-pronto.service"]])
        self.assertTrue(self.k._state_unverified)
        found = selfprotect.findings(ev)
        self.assertEqual([x["sev"] for x in found], ["crit"])
        self.assertIn("lee-pronto.service", found[0]["detail"])
        self.assertIn("sudo arx account recover mperez", found[0]["why"])
        self.assertTrue(self.start_with(["cryptsetup.target", "systemd-udevd.service", "lee-pronto.service"]),
                        "hasta que una cuenta lo dé por bueno, cada arranque")

    def _early(self, names):
        from unittest import mock
        from arx.modules import selfprotect
        return mock.patch.dict(selfprotect._PREPARED, {"boot_early": names})

    def test_what_only_the_kernel_log_has_comes_and_goes_without_a_word(self):
        """Lo que PID 1 dijo antes de que hubiera diario cambia de un arranque a otro."""
        with self._early(["sys-kernel-debug.mount"]):
            self.assertEqual(self.start_with(["a.service"]), [])
        with self._early([]):
            self.assertEqual(self.start_with(["a.service", "sys-kernel-debug.mount"]), [])
        with self._early(["a.service", "x.service"]):
            self.assertEqual([e["units"] for e in self.start_with(["sys-kernel-debug.mount"])], [["x.service"]])

    def test_a_list_made_without_the_kernel_log_takes_it_once(self):
        with self._early([]):
            self.start_with(["a.service"])
            self.k.auth.pop("boot_early")
            self.assertTrue(self.k._persist_auth())
            self.assertEqual([e["units"] for e in self.start_with(["a.service", "b.service"])], [["b.service"]])
        self.k._state_unverified = False
        self.start_with(["a.service"])
        with self._early(["c.mount"]):
            self.assertEqual(self.start_with(["a.service"]), [])
            self.assertIs(self.k.auth["boot_early"], True)
        with self._early(["c.mount", "d.mount"]):
            self.assertEqual([e["units"] for e in self.start_with(["a.service"])], [["d.mount"]])

    def test_what_could_not_be_checked_is_said_apart(self):
        from unittest import mock
        from arx.modules import earlyunits
        self.start_with(["a.service"])
        with mock.patch.object(earlyunits, "look", lambda units: (set(), {"n.service"})):
            ev, = self.start_with(["a.service", "m.service", "n.service"])
        self.assertEqual((ev["units"], ev["unsure"]), (["m.service", "n.service"], ["n.service"]))

    def test_a_new_unit_that_explains_itself_becomes_the_usual_without_a_word(self):
        """Un disco nuevo, un snap al día o el servicio de un paquete: ni aviso ni nada que rehacer, y queda como lo de siempre."""
        from unittest import mock
        from arx.modules import earlyunits
        self.start_with(["a.service"])
        asked = []

        def look(units):
            asked.append(sorted(units))
            return set(units) & {"systemd-fsck@dev-sdb1.service"}, set()
        with mock.patch.object(earlyunits, "look", look):
            now = ["a.service", "systemd-fsck@dev-sdb1.service"]
            self.assertEqual(self.start_with(now), [])
            self.assertFalse(self.k._state_unverified)
            self.assertEqual(self.start_with(now), [])
            self.assertEqual(asked, [["systemd-fsck@dev-sdb1.service"]])     # solo lo nuevo, y una vez
            ev = self.start_with([*now, "nueva.service"])
            self.assertEqual([e["units"] for e in ev], [["nueva.service"]])
            self.assertTrue(self.k._state_unverified)

    def test_what_does_not_fit_is_never_of_this_boot(self):
        from arx.modules import selfprotect, tpmlock
        cur = [f"z{i}.service" for i in range(30)]
        got = selfprotect.Keeper._boot_before_with([f"a{i}.service" for i in range(tpmlock.BEFORE_MAX)], cur)
        self.assertEqual(len(got), tpmlock.BEFORE_MAX)
        self.assertLessEqual(set(cur), set(got))

    def test_the_first_list_is_on_disk_before_anything_else(self):
        """Un gate que muere justo después de arrancar (SIGKILL) ya dejó la primera lista: la siguiente la compara."""
        self.start_with(["a.service"])
        self.assertEqual([e["units"] for e in self.start_with(["a.service", "nueva.service"], killed=True)],
                         [["nueva.service"]])

    def test_abandoning_the_codes_makes_it_the_usual(self):
        from unittest import mock
        from arx.modules import selfprotect
        self.start_with(["a.service"])
        self.start_with(["a.service", "nueva.service"])
        with mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False):
            self.k._abandon_locked("mperez")
        self.assertFalse(self.k._state_unverified)
        self.assertEqual(self.start_with(["a.service", "nueva.service"]), [])
        self.assertFalse(self.k._state_unverified)

    def test_writing_the_codes_again_makes_it_the_usual(self):
        from unittest import mock
        from arx.modules import selfprotect
        self.start_with(["a.service"])
        self.start_with(["a.service", "nueva.service"])
        selfprotect._totp_path().unlink(missing_ok=True)
        self.k.accts.setdefault("secrets", {})["mperez"] = self.secrets["mperez"]
        with mock.patch.object(selfprotect.Keeper, "_secrets_expected", lambda k: False):
            self.k._sync_totp()
        self.assertFalse(self.k._state_unverified)
        self.assertEqual(self.start_with(["a.service", "nueva.service"]), [])

    def test_a_state_that_cannot_be_checked_brings_no_list(self):
        """Una lista más larga taparía lo nuevo: de un estado que no se comprueba no se toma, ni se sella la primera."""
        from unittest import mock
        self.start_with(["a.service"])
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("forged", {**d, "boot_before": ["b.service"]})):
            self.assertEqual(self.start_with(["b.service"]), [])
            self.assertNotIn("boot_before", self.k.auth)
            self.assertTrue(self.k._state_unverified)      # del disco, de todos modos, solo lo que no afloja

    def test_without_the_early_unit_in_this_boot_nothing_is_compared(self):
        self.assertEqual(self.start_with(None), [])
        self.assertNotIn("boot_before", self.k.auth)


class OthersCloseItOnceTheGateIsDone(_Halves):
    """La guardiana y `arx doctor` cierran el índice que sigue abierto, pero nunca antes de que el gate lo lea."""

    def setUp(self):
        super().setUp()
        from unittest import mock
        from arx import sdbus
        from arx.modules import selfprotect, tpmlock
        self.tl, self.reply, self.unit, self.slept = tpmlock, None, "active", []
        tpmseal.half_start()
        self.next_boot()
        self.assertEqual(tpmseal.half_lock_state(), "open")
        for p in (mock.patch.object(selfprotect, "gate_status", lambda timeout=3.0: self.reply),
                  mock.patch.object(sdbus, "show", lambda unit, props: self.unit and {"ActiveState": self.unit})):
            p.start()
            self.addCleanup(p.stop)

    def close(self, *steps):
        """close_when_read, con un paso tras cada espera; al acabarse, se para."""
        steps = list(steps)

        def sleep(s):
            self.slept.append(tpmseal.half_lock_state())
            if not steps:
                raise InterruptedError
            steps.pop(0)()
        try:
            self.tl.close_when_read(sleep)
        except InterruptedError:
            return "waiting"
        return tpmseal.half_lock_state()

    def said(self, state, **more):
        self.reply = {"loaded": True, "tpm_half": {"state": state, **more}}

    def test_it_waits_while_the_gate_has_still_to_read_it(self):
        for state in (None, "error", "held"):
            self.said(state)
            self.assertEqual(self.close(*[lambda: None] * 20), "waiting", state)
        self.said("denied", taking_over=True)
        self.assertEqual(self.close(), "waiting")
        self.assertIsNone(self.tl.doctor_line())
        self.assertEqual(set(self.slept) | {tpmseal.half_lock_state()}, {"open"})
        self.assertEqual(self.close(lambda: self.said("ok")), "locked")

    def test_with_nobody_to_read_it_it_is_closed_at_once(self):
        for state in ("ok", "locked", "replaced", "denied"):
            self.said(state)
            self.assertEqual(self.tl.gate_reads(), "no", state)
        self.reply, self.unit = None, "inactive"
        self.assertEqual((self.close(), self.slept), ("locked", []))

    def test_a_gate_that_says_nothing_has_its_time(self):
        self.assertEqual(self.close(), "waiting")
        self.assertIsNone(self.tl.doctor_line())
        self.assertEqual(self.close(*[lambda: None] * 9), "locked")
        self.assertGreaterEqual((len(self.slept) - 1) * self.tl.CLOSE_LOOK_S, self.tl.SILENT_S)

    def test_a_tpm_that_does_not_answer_is_asked_again(self):
        from unittest import mock
        self.said("ok")
        real, failed = tpmseal.half_lock, []

        def lock():
            if len(failed) < 2:
                failed.append(1)
                raise tpmseal.TPMError(0x922, "retry")
            return real()
        with mock.patch.object(tpmseal, "half_lock", lock):
            self.assertEqual(self.close(*[lambda: None] * 3), "locked")
        self.assertEqual(self.slept, ["open", "open"])

    def test_the_doctor_closes_it_when_the_gate_is_done(self):
        self.said("ok")
        self.assertIsNotNone(self.tl.doctor_line())
        self.assertEqual(tpmseal.half_lock_state(), "locked")


class ThePackageTakesEveryPinOfTheEarlyUnit(unittest.TestCase):
    def test_every_name_is_in_the_package_script(self):
        import re
        from arx.modules import tpmlock
        path = os.path.join(os.path.dirname(__file__), "..", "packaging", "pkg-stop.sh")
        with open(path, encoding="utf-8") as f:
            names = re.search(r'^arx_early_pins="([^"]*)"$', f.read(), re.M).group(1).split()
        self.assertEqual(sorted(names), sorted(v for k, v in vars(tpmlock).items() if k == "PIN" or k.endswith("_PIN")))


class WhenSystemdSaysATime(unittest.TestCase):
    """Una marca de tiempo de una unidad: el número, 0 si no la tiene y None si systemd no contesta."""

    def ask(self, shown, answers, no_processes=False):
        import subprocess
        from unittest import mock
        from arx import sdbus
        from arx.modules import pkgdb, service, tpmlock
        self.asked, answers = [], list(answers)

        def systemctl(*a, **k):
            self.asked.append(a)
            rc, out = answers.pop(0)
            return subprocess.CompletedProcess(a, rc, stdout=out, stderr="")
        with mock.patch.object(sdbus, "show", lambda unit, props: shown), \
                mock.patch.object(service, "systemctl", systemctl), \
                mock.patch.object(pkgdb, "NO_PROCESSES", no_processes), \
                mock.patch.object(tpmlock.time, "sleep", lambda s: None):
            return tpmlock._mono("ExecMainExitTimestampMonotonic", tpmlock.UNIT)

    def test_the_socket_first(self):
        self.assertEqual(self.ask({"ExecMainExitTimestampMonotonic": "77"}, []), 77)
        self.assertEqual(self.ask({"ExecMainExitTimestampMonotonic": "0"}, []), 0)

    def test_systemctl_when_the_socket_does_not_answer(self):
        self.assertEqual(self.ask(None, [(1, ""), (124, ""), (0, "55\n")]), 55)
        self.assertEqual(self.ask(None, [(0, "\n")]), 0)

    def test_none_is_no_answer(self):
        self.assertIsNone(self.ask(None, [(1, "")] * 3))
        self.assertIsNone(self.ask(None, [], no_processes=True))
        self.assertEqual(self.asked, [])


class WhatStartedBeforeSysinit(unittest.TestCase):
    """De qué se saca la lista: el diario de PID 1 de este arranque (empezar y terminar de arrancar una unidad), hasta
    que se llega a sysinit.target, solo si arx-tpm-lock corrió en este arranque."""

    def run_with(self, stamps, journal):
        import json
        import subprocess
        from unittest import mock
        from arx import runcmd, sdbus
        from arx.modules import service, tpmlock
        self.calls = []

        def show(*a, **k):
            return subprocess.CompletedProcess(a, 0, stdout=f"{stamps.get((a[2], a[-1]), 0)}\n", stderr="")

        def run(argv, **k):
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="\n".join(
                x if isinstance(x, str) else json.dumps(x) for x in journal), stderr="")
        with mock.patch.object(sdbus, "show", lambda unit, props: None), mock.patch.object(service, "systemctl", show), \
                mock.patch.object(runcmd, "tool", lambda n: "/bin/" + n), mock.patch.object(runcmd, "run", run):
            got, self.early = tpmlock.started()
            return got

    def test_what_it_only_said_to_the_kernel_log(self):
        from arx.modules import tpmlock

        def said(text, at="50", pid="1", **more):
            return {"_TRANSPORT": "kernel", "SYSLOG_IDENTIFIER": "systemd", "SYSLOG_PID": pid, "MESSAGE": text,
                    "_SOURCE_MONOTONIC_TIMESTAMP": at, "__MONOTONIC_TIMESTAMP": "1900", **more}
        got = self.run_with({("ExecMainStartTimestampMonotonic", tpmlock.UNIT): 900,
                             ("ActiveEnterTimestampMonotonic", "sysinit.target"): 2000},
                            [{"UNIT": "a.service", "__MONOTONIC_TIMESTAMP": "100"},
                             said("Mounting sys-kernel-debug.mount - Kernel Debug File System..."),
                             said("Starting b.service..."), said("Listening on c.socket - C socket."),
                             said("Started a.service - A."), said("Started d.path - D."), said("Reached target e.target."),
                             said("Starting Load Kernel Modules..."), said("Starting f.service - F...", at="2001"),
                             said("Starting g.service - G...", pid="77"), said("Starting b.service", MESSAGE=[1, 2])])
        self.assertEqual((got, self.early), (["a.service"], ["b.service", "c.socket", "sys-kernel-debug.mount"]))

    def test_up_to_sysinit_without_itself(self):
        from arx.modules import tpmlock
        got = self.run_with({("ExecMainStartTimestampMonotonic", tpmlock.UNIT): 900,
                             ("ActiveEnterTimestampMonotonic", "sysinit.target"): 2000},
                            [{"UNIT": "initrd-lee.service", "__MONOTONIC_TIMESTAMP": "100"},
                             {"UNIT": tpmlock.UNIT, "__MONOTONIC_TIMESTAMP": "800"},
                             {"UNIT": "a-la-vez.service", "__MONOTONIC_TIMESTAMP": "1200"},
                             {"UNIT": "despues.service", "__MONOTONIC_TIMESTAMP": "2001"},
                             {"UNIT": "dev-sdb1.device", "__MONOTONIC_TIMESTAMP": "300"},     # no ejecutan nada
                             {"UNIT": "cryptsetup.target", "__MONOTONIC_TIMESTAMP": "300"},
                             {"UNIT": "system-x.slice", "__MONOTONIC_TIMESTAMP": "300"},
                             {"__MONOTONIC_TIMESTAMP": "50"}, "no es json", "[1]", "7"])
        self.assertEqual(got, ["a-la-vez.service", "initrd-lee.service"])
        argv = self.calls[0]
        self.assertIn("-b", argv)
        self.assertIn("_PID=1", argv)
        self.assertIn("MESSAGE_ID=7d4958e842da4a758f6c1cdc7b36dcc5", argv)
        self.assertIn("MESSAGE_ID=39f53479d3a045ac8e11786248231fbf", argv)

    def test_the_gate_looks_before_its_barriers_when_the_tpm_answered(self):
        from unittest import mock
        from arx.modules import selfprotect, tpmlock
        for state, want in (("ok", ["x.service"]), ("locked", ["x.service"]), ("error", ["x.service"]), ("none", None), ("unused", None)):
            with self.subTest(state=state), mock.patch.dict(selfprotect._PREPARED, {}, clear=True), \
                    mock.patch.object(selfprotect, "half_prepare", lambda s=state: {"state": s}), \
                    mock.patch.object(selfprotect, "totp_data_key", lambda create=False: None), \
                    mock.patch.object(tpmlock, "started", lambda: (["x.service"], ["y.mount"])):
                selfprotect.prepare_gate()
                self.assertEqual(selfprotect._PREPARED.get("boot_before"), want)

    def test_without_the_unit_in_this_boot_or_sysinit_none(self):
        from arx.modules import tpmlock
        self.assertIsNone(self.run_with({("ActiveEnterTimestampMonotonic", "sysinit.target"): 2000},
                                        [{"UNIT": "a.service", "__MONOTONIC_TIMESTAMP": "1"}]))
        self.assertIsNone(self.run_with({("ExecMainStartTimestampMonotonic", tpmlock.UNIT): 900},
                                        [{"UNIT": "a.service", "__MONOTONIC_TIMESTAMP": "1"}]))


class _FakePin:
    """bpffs sin núcleo: un mapa fijado en PIN, en un diccionario."""

    def __init__(self, test):
        from unittest import mock
        from arx.modules import bpflsm, tpmlock
        self.maps, self.pins, self.next = {}, {}, [100]

        def create(ks, vs, n, name, kind=0, flags=0):
            fd = os.open(os.devnull, os.O_RDONLY)
            self.maps[fd] = {}
            return fd

        def update(fd, k, v):
            self.maps[self.pins.get(fd, fd)][k] = v

        def pin(fd, path):
            self.pins[path] = self.maps[fd]

        def get(path, flags=0):
            if path not in self.pins:
                raise bpflsm.BpfError(2, "no such pin")
            fd = os.open(os.devnull, os.O_RDONLY)
            self.maps[fd] = self.pins[path]
            return fd

        def elem(cmd, fd, k, v=None, flags=0):
            return self.maps[fd].get(k, b"\0" * len(v or b""))

        def unlink(path, real=os.unlink):
            if path == tpmlock.PIN:
                if path not in self.pins:
                    raise FileNotFoundError(path)
                del self.pins[path]
                return None
            return real(path)
        for p in (mock.patch.object(bpflsm, "map_create", create), mock.patch.object(bpflsm, "map_update", update),
                  mock.patch.object(bpflsm, "obj_pin", pin), mock.patch.object(bpflsm, "obj_get", get),
                  mock.patch.object(bpflsm, "_elem", elem), mock.patch.object(tpmlock.os, "unlink", unlink),
                  mock.patch.object(tpmlock, "present", lambda: tpmlock.PIN in self.pins)):
            p.start()
            test.addCleanup(p.stop)


class TheEarlyUnitLeavesItToTheGate(_Halves):
    """arx-tpm-lock lee y cierra antes que nadie, y deja el resultado y el valor en un mapa fijado; el gate lo toma, lo
    pone a ceros y lo quita. Un valor que no abre el testigo es «replaced», aunque venga del mapa."""

    def setUp(self):
        super().setUp()
        from arx.modules import selfprotect, tpmlock
        self.sp, self.tl = selfprotect, tpmlock
        self.pin = _FakePin(self)
        self.sp._PREPARED.clear()
        self.addCleanup(self.sp._PREPARED.clear)
        from unittest import mock
        p = mock.patch.object(selfprotect, "_half_create_here", lambda: self.on)
        self.on = True                       # la autoprotección, puesta
        p.start()
        self.addCleanup(p.stop)
        self.remade = False
        self.sysctl = {"put": True, "held": True, "released": []}
        for p in (mock.patch.object(tpmlock, "guard_possible", lambda: True),
                  mock.patch.object(tpmlock, "_guard", lambda fd: True),
                  mock.patch.object(tpmlock, "_ftrace_on", lambda path=None: True),
                  mock.patch.object(tpmlock, "sysctl_guard", lambda: self.sysctl["put"]),
                  mock.patch.object(tpmlock, "sysctl_held", lambda exit_us=None: self.sysctl["held"]),
                  mock.patch.object(tpmlock, "release_sysctl", lambda gate_id: self.sysctl["released"].append(gate_id)),
                  mock.patch.object(tpmlock, "_remade", lambda exit_us: self.since.append(exit_us) or self.remade),
                  mock.patch.object(tpmlock, "_mono", lambda prop, unit: self.gate_us),
                  mock.patch.object(tpmlock, "_unit_exit_us", lambda: 1)):
            p.start()
            self.addCleanup(p.stop)
        self.since, self.gate_us = [], 0

    def first(self):
        """El primer arranque con la mitad del TPM: la crea el gate; después, otro arranque."""
        self.assertEqual(self.sp.half_prepare()["state"], "created")
        got = tpmseal._half["auth"]
        self.next_boot()
        return got

    def test_the_first_time_the_unit_leaves_it_to_the_gate_and_then_the_gate_takes_what_it_read(self):
        self.assertEqual(self.tl.run_unit(), 0)
        self.assertEqual(tpmseal.half_lock_state(), "absent")               # sin nada apuntado, nada se toca
        self.assertEqual(self.sysctl["released"], [None])
        self.assertNotIn(self.tl.PIN, self.pin.pins)
        first = self.first()
        self.assertEqual(self.tl.run_unit(), 0)
        self.assertIsNone(tpmseal._half["auth"])                            # la unidad no se queda con nada
        self.assertEqual(tpmseal.half_read_once()[0], "locked")
        self.assertEqual(self.sp.half_prepare(), {"state": "ok", "from": "map"})
        self.assertEqual(tpmseal._half["auth"], first)
        self.assertNotIn(self.tl.PIN, self.pin.pins)                         # el mapa, quitado

    def soft_reboot(self, auth):
        """El gate se va en un soft-reboot: el proceso siguiente no sabe nada y el índice del TPM sigue cerrado."""
        self.assertTrue(self.tl.leave("next", *tpmseal.half_wrap(tpmseal._auth_value(create=False), auth)))
        tpmseal._half.update(auth=None, done=None, other=False)
        tpmseal._read.clear()
        self.sp._PREPARED.clear()

    def test_after_a_soft_reboot_the_gate_takes_what_the_one_before_left(self):
        first = self.first()
        self.tl.run_unit()
        self.sp.half_prepare()
        self.soft_reboot(first)
        self.assertEqual(tpmseal.half_read_once()[0], "locked")             # el TPM ya no la da en este arranque
        self.assertEqual(self.sp.half_prepare(), {"state": "ok", "from": "next"})
        self.assertEqual(tpmseal._half["auth"], first)
        self.assertNotIn(self.tl.PIN, self.pin.pins)                         # una sola vez

    def test_what_the_gate_left_is_judged_since_that_gate_ended(self):
        first = self.first()
        self.gate_us = 900
        self.tl.run_unit()
        self.sp.half_prepare()
        self.assertEqual(self.since[-1], 1)                                  # lo de la unidad temprana, desde su salida
        self.soft_reboot(first)
        self.assertEqual(self.sp.half_prepare(), {"state": "ok", "from": "next"})
        self.assertEqual(self.since[-1], 900)

    def test_without_knowing_when_that_gate_ended_it_waits(self):
        first = self.first()
        self.tl.run_unit()
        self.sp.half_prepare()
        self.soft_reboot(first)
        self.gate_us = None
        self.assertEqual(self.sp.half_prepare()["state"], "error")
        self.assertIn(self.tl.PIN, self.pin.pins)                            # sigue ahí para la vuelta siguiente
        self.gate_us = 0
        self.assertEqual(self.sp.half_prepare(), {"state": "ok", "from": "next"})

    def test_kept_by_systemd_what_the_gate_left_is_only_removed(self):
        from unittest import mock
        from arx.modules import halfstore
        first = self.first()
        self.tl.run_unit()
        self.sp.half_prepare()
        self.soft_reboot(first)
        with mock.patch.object(halfstore, "take", lambda: [(halfstore.FDNAME, first)]):
            self.assertEqual(self.sp.half_prepare(), {"state": "ok", "from": "store"})
        self.assertEqual(tpmseal._half["auth"], first)
        self.assertNotIn(self.tl.PIN, self.pin.pins)

    def test_after_a_soft_reboot_another_value_is_not_taken(self):
        self.first()
        self.tl.run_unit()
        self.sp.half_prepare()
        self.soft_reboot(bytes(32))
        got = self.sp.half_prepare()
        self.assertEqual((got["state"], got["from"]), ("replaced", "next"))
        self.assertNotIn("rotated", got)                                     # el índice del TPM es el de siempre
        self.assertIsNone(tpmseal._half["auth"])

    def test_after_a_soft_reboot_it_is_not_lost_when_the_tpm_does_not_answer(self):
        from unittest import mock
        first = self.first()
        self.tl.run_unit()
        self.sp.half_prepare()
        self.soft_reboot(first)

        def busy(auth):
            raise tpmseal.TPMError(0x922, "retry")
        with mock.patch.object(tpmseal, "half_verified", busy):
            self.assertEqual(self.sp.half_prepare()["state"], "error")
        self.assertEqual(self.sp.half_prepare(self.sp._PREPARED["half_held"]), {"state": "ok", "from": "next"})
        self.assertEqual(tpmseal._half["auth"], first)

    def test_with_the_protection_off_none_is_made(self):
        self.on = False
        self.assertEqual(self.tl.run_unit(), 0)
        self.assertEqual(self.sp.half_prepare(), {"state": "unused"})
        self.assertEqual(tpmseal.half_lock_state(), "absent")
        self.assertFalse(tpmseal.half_record_path().exists())

    def test_what_the_unit_left_is_not_lost_when_the_tpm_does_not_answer_the_gate(self):
        """El mapa se toma una vez: si el TPM no contesta al comprobar el valor, el gate lo guarda para la siguiente."""
        from unittest import mock
        first = self.first()
        self.tl.run_unit()

        def busy(auth):
            raise tpmseal.TPMError(0x922, "retry")
        with mock.patch.object(tpmseal, "half_verified", busy):
            self.assertEqual(self.sp.half_prepare()["state"], "error")
        self.assertNotIn(self.tl.PIN, self.pin.pins)
        self.assertIsNotNone(self.sp._PREPARED["half_held"])
        self.assertEqual(self.sp.half_prepare(self.sp._PREPARED["half_held"]), {"state": "ok", "from": "map"})
        self.assertEqual(tpmseal._half["auth"], first)

    def test_what_the_unit_read_reaches_the_gate_when_the_tpm_stops_answering(self):
        """El TPM deja de contestar en cada orden de la unidad temprana: el gate acaba siempre con el mismo valor."""
        from unittest import mock
        first, real = self.first(), tpmseal._Tpm.run
        orders, cut = [], [0]

        def run(t, cc, *a, **k):
            orders.append(cc)
            if cut[0] <= len(orders) <= cut[0] + 1:
                raise tpmseal.TPMError(0x922, "retry")
            return real(t, cc, *a, **k)

        def boot(at):
            orders.clear()
            cut[0] = at
            with mock.patch.object(tpmseal._Tpm, "run", run), mock.patch.object(self.tl.time, "sleep", lambda s: None):
                self.assertEqual(self.tl.run_unit(), 0)
            told = list(orders)
            self.assertEqual(tpmseal._read, {})
            tpmseal._busy["until"] = 0.0
            _flush(self.tpm)
            tpmseal._half.update(auth=None, h=None, name=None)          # la unidad es otro proceso
            got = self.sp.half_prepare()
            self.assertEqual((got["state"], tpmseal._half["auth"]), ("ok", first), (at, got))
            self.assertNotEqual(tpmseal.half_lock_state(), "open")
            self.next_boot()
            return told, got.get("from")
        told, _from = boot(1000)
        read = told.index(tpmseal.CC_NV_READ) + 1
        for at in sorted({*range(1, len(told) + 1, 6), read, read + 1, read + 2, len(told)}):
            came = boot(at)[1]
            self.assertTrue(came == "map" or at <= read, (at, came))

    def test_systemd_that_does_not_answer_leaves_the_map_for_later(self):
        from unittest import mock
        first = self.first()
        self.tl.run_unit()
        with mock.patch.object(self.tl, "_unit_exit_us", lambda: None):
            self.assertEqual(self.sp.half_prepare()["state"], "error")
        self.assertIn(self.tl.PIN, self.pin.pins)                            # sin abrir: la apertura es una sola
        self.assertEqual(self.sp.half_prepare(self.sp._PREPARED["half_held"]), {"state": "ok", "from": "map"})
        self.assertEqual(tpmseal._half["auth"], first)

    def test_a_half_left_by_someone_else_is_replaced_also_as_created(self):
        """Un mapa puesto por otro (antes del gate, o con el gate rearrancando): ni «ok» ni «created» se toman sin lo
        apuntado y el testigo."""
        self.first()
        self.tl.run_unit()
        self.sp.half_prepare()
        with tpmseal._Tpm("swtpm") as t:
            name = tpmseal._half_readpublic(t)[2]
        for state in ("ok", "created"):
            with self.subTest(state=state):
                self.next_boot()
                self.tl.leave(state, os.urandom(32), name)
                self.assertEqual(self.sp.half_prepare()["state"], "replaced")
                self.assertIsNone(tpmseal._half["auth"])

    def test_without_the_unit_the_gate_reads_it_itself(self):
        self.assertEqual(self.sp.half_prepare()["state"], "created")
        self.next_boot()
        self.assertEqual(self.sp.half_prepare(), {"state": "ok"})

    def test_read_before_the_gate_it_is_as_already_read(self):
        """La guarda de una sola apertura niega al gate (alguien lo abrió antes): crítico como «locked»; nada se toma."""
        from unittest import mock
        from arx.modules import bpflsm
        self.first()
        self.tl.run_unit()
        real = bpflsm.obj_get

        def denied(path, flags=0):
            if path == self.tl.PIN:
                raise bpflsm.BpfError(1, "Operation not permitted")
            return real(path, flags)
        with mock.patch.object(bpflsm, "obj_get", denied):
            self.assertEqual(self.sp.half_prepare()["state"], "locked")
        self.assertIsNone(tpmseal._half["auth"])
        self.assertNotIn(self.tl.PIN, self.pin.pins)

    def test_with_the_trampolines_off_when_the_gate_takes_it_is_as_already_read(self):
        from unittest import mock
        self.first()
        self.tl.run_unit()
        with mock.patch.object(self.tl, "_ftrace_on", lambda path=None: False):
            self.assertEqual(self.sp.half_prepare()["state"], "locked")
        self.assertIsNone(tpmseal._half["auth"])
        self.assertNotIn(self.tl.PIN, self.pin.pins)

    def test_a_guard_remade_after_the_unit_is_as_already_read(self):
        self.first()
        self.tl.run_unit()
        self.remade = True
        self.assertEqual(self.sp.half_prepare()["state"], "locked")
        self.assertIsNone(tpmseal._half["auth"])

    def test_without_the_guard_the_unit_leaves_the_index_to_the_gate(self):
        from unittest import mock
        with mock.patch.object(self.tl, "guard_possible", lambda: False):
            self.assertEqual(self.tl.run_unit(), 0)
        self.assertEqual(tpmseal.half_lock_state(), "absent")               # ni lo creó ni lo cerró
        self.assertEqual(self.sp.half_prepare()["state"], "created")

    def test_without_the_sysctl_program_the_unit_leaves_it_to_the_gate(self):
        self.sysctl["put"] = False
        self.assertEqual(self.tl.run_unit(), 0)
        self.assertEqual(tpmseal.half_lock_state(), "absent", "ni lo creó ni lo cerró")
        self.assertEqual(self.sp.half_prepare()["state"], "created")

    def test_ftrace_put_to_zero_before_the_sysctl_program_the_unit_lets_it_go(self):
        from unittest import mock
        with mock.patch.object(self.tl, "_ftrace_on", mock.Mock(side_effect=[True, False])):
            self.assertEqual(self.tl.run_unit(), 0)
        self.assertEqual(self.sysctl["released"], [None])
        self.assertEqual(tpmseal.half_lock_state(), "absent")

    def test_with_ftrace_at_zero_it_is_said_and_nothing_is_put(self):
        import contextlib
        import io
        from unittest import mock
        out = io.StringIO()
        with mock.patch.object(self.tl, "_ftrace_on", lambda path=None: False), contextlib.redirect_stdout(out), \
                mock.patch.object(self.tl, "sysctl_guard", lambda: self.fail("no se pone")):
            self.assertEqual(self.tl.run_unit(), 0)
        self.assertIn("ftrace_enabled", out.getvalue())
        self.assertEqual(tpmseal.half_lock_state(), "absent")

    def test_without_its_sysctl_program_when_the_gate_takes_it_is_as_already_read(self):
        self.first()
        self.tl.run_unit()
        self.sysctl["held"] = False
        self.assertEqual(self.sp.half_prepare()["state"], "locked")
        self.assertIsNone(tpmseal._half["auth"])

    def test_the_guard_program_is_assembled(self):
        code = self.tl.once_program(1234, 52, 7)
        self.assertEqual(len(code) % 8, 0)
        self.assertGreater(len(code), 8 * 10)

    def test_its_unit_goes_before_everything_else(self):
        text = self.tl.unit_text("/usr/bin/arx")
        self.assertIn("DefaultDependencies=no", text)
        self.assertIn("Before=sysinit.target arx-gate.service", text)
        self.assertIn("ExecStart=/usr/bin/arx gate tpm-lock", text)
        self.assertIn("WantedBy=sysinit.target", text)


class TheGuardOfTheEarlyMap(unittest.TestCase):
    """La guarda de una sola apertura: con bpf en lsm=, el gancho LSM de bpf(2); sin él, BPF_MODIFY_RETURN sobre
    security_bpf_map con el mismo programa; sin ninguno, la unidad no deja nada. Sus nombres llevan el prefijo de los
    conjuntos (con un gate vivo nadie más los crea) sin ser el de un conjunto."""

    def setUp(self):
        from arx.modules import tpmlock
        self.tl = tpmlock

    def guard_with(self, lsm, funcs, ftrace=("1", "1")):
        """_guard de verdad con el núcleo de mentira: qué gancho pide y con qué tipos."""
        from unittest import mock
        from arx.modules import bpflsm
        loads, pins = [], []

        class B:
            KIND_FUNC = bpflsm.BTF.KIND_FUNC

            def __init__(self, data):
                pass

            def find(self, kind, name):
                return funcs.get(name)

            def member(self, struct_name, field):
                return 52
        B.__name__ = "BTF"
        made = iter(range(300, 310))
        with mock.patch.object(bpflsm, "BTF", B), mock.patch.object(bpflsm, "lsm_list", lambda path=None: lsm), \
                mock.patch("builtins.open", mock.mock_open(read_data=b"")), \
                mock.patch.object(bpflsm, "map_create", lambda *a, **k: next(made)), \
                mock.patch.object(bpflsm, "map_info", lambda fd: {"id": 7}), \
                mock.patch.object(bpflsm, "prog_load", lambda insns, hook, name, flags=0, prog_type=None,
                                  attach_type=None: loads.append((hook, prog_type, attach_type)) or (next(made), "")), \
                mock.patch.object(bpflsm, "attach", lambda fd: next(made)), \
                mock.patch.object(bpflsm, "obj_pin", lambda fd, path: pins.append(path)), \
                mock.patch.object(self.tl.os, "close", lambda fd: None), \
                mock.patch.object(self.tl, "_ftrace_on", mock.Mock(side_effect=[x == "1" for x in ftrace])), \
                mock.patch.object(self.tl, "map_arg", lambda btf, func: 0 if func in funcs else None):
            possible = self.tl.guard_possible()
            done = self.tl._guard(5) if possible else None
        return possible, done, loads, pins

    def test_with_bpf_in_lsm_the_guard_is_an_lsm_program(self):
        possible, done, loads, pins = self.guard_with(["lockdown", "bpf"], {"bpf_lsm_bpf_map": 11, "security_bpf_map": 12})
        self.assertTrue(possible and done)
        self.assertEqual(loads, [(11, None, None)])
        self.assertEqual(sorted(pins), sorted([self.tl.COUNT_PIN, self.tl.PROG_PIN, self.tl.LINK_PIN]))

    def test_without_bpf_in_lsm_it_modifies_the_return_of_security_bpf_map(self):
        from arx.modules import bpflsm
        possible, done, loads, _pins = self.guard_with(["lockdown", "apparmor"], {"bpf_lsm_bpf_map": 11,
                                                                                  "security_bpf_map": 12})
        self.assertTrue(possible and done)
        self.assertEqual(loads, [(12, bpflsm.BPF_PROG_TYPE_TRACING, self.tl.BPF_MODIFY_RETURN)])
        self.assertEqual(self.tl.BPF_MODIFY_RETURN, 26)

    def test_with_the_trampolines_off_it_is_not_put(self):
        """kernel.ftrace_enabled=0: ni el gancho LSM ni BPF_MODIFY_RETURN corren; la guarda no se da por puesta."""
        funcs = {"bpf_lsm_bpf_map": 11, "security_bpf_map": 12}
        self.assertEqual(self.guard_with(["bpf"], funcs, ftrace=("0",))[:2], (False, None))
        possible, done, _loads, pins = self.guard_with(["bpf"], funcs, ftrace=("1", "0"))
        self.assertTrue(possible)
        self.assertFalse(done, "apagado entre comprobarlo y engancharla")
        self.assertEqual(pins, [])

    def test_what_says_whether_the_trampolines_run(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ftrace_enabled")
            for text, want in (("1\n", True), ("0\n", False)):
                with open(p, "w", encoding="ascii", newline="\n") as f:
                    f.write(text)
                self.assertEqual(self.tl._ftrace_on(p), want)
            self.assertTrue(self.tl._ftrace_on(os.path.join(d, "no-hay")), "sin ftrace en el núcleo, el trampolín va")

    def test_without_either_there_is_no_guard(self):
        self.assertEqual(self.guard_with(["apparmor"], {"bpf_lsm_bpf_map": 11})[:2], (False, None))

    def test_the_map_is_found_by_its_name_and_looked_at_before_reading(self):
        import struct
        from arx.modules import bpflsm
        from test_060_bpflsm import BTFBuilder
        b = BTFBuilder()
        ptr = b.add("", 2, 0, 0)
        for func, names in (("bpf_lsm_bpf_map", ["map__nullable", "fmode"]), ("security_bpf_map", ["x", "map"])):
            proto = b.add("", 13, len(names), 0, b"".join(struct.pack("<II", b.s(n), ptr) for n in names))
            b.add(func, 12, 0, proto)
        t = bpflsm.BTF(b.blob())
        self.assertEqual((self.tl.map_arg(t, "bpf_lsm_bpf_map"), self.tl.map_arg(t, "security_bpf_map")), (0, 1))
        self.assertIsNone(self.tl.map_arg(t, "no_existe"))
        code = self.tl.once_program(9, 52, 3, 1)
        first = [struct.unpack_from("<BBhi", code, 8 * i) for i in range(3)]
        self.assertEqual((first[1][0], first[1][2]), (0x79, 8), "ldx_dw del segundo argumento")
        self.assertEqual((first[2][0], first[2][1] & 0x0F, first[2][3]), (0x15, 1, 0), "comparado con 0 antes de leer")

    def kernel(self, attached=(), load_ns=0, pin_fails=False):
        """El núcleo de mentira para el programa de sysctl de arx-tpm-lock: lo que se pide, en orden."""
        import struct
        from unittest import mock
        from arx.modules import bpflsm, sysctlguard

        class Root:
            fd = 77

            def close(self):
                calls.append(("close-root",))
        calls, made = [], iter(range(200, 230))
        self.attached = list(attached)

        def pin(fd, path):
            if pin_fails:
                raise OSError(28, "ENOSPC")
            calls.append(("pin", path))
        patches = [mock.patch.object(self.tl, "_cg_root", lambda: Root()),
                   mock.patch.object(bpflsm, "map_create", lambda *a, **k: calls.append(("map", a[3])) or next(made)),
                   mock.patch.object(bpflsm, "map_update", lambda fd, k, v: calls.append(("update", fd, v))),
                   mock.patch.object(bpflsm, "seed_tries", lambda fd: calls.append(("seed", fd))),
                   mock.patch.object(sysctlguard, "offsets", lambda: {"tgid": 1, "comm": 2}),
                   mock.patch.object(sysctlguard, "load", lambda off, maps: calls.append(("load", sorted(maps))) or 300),
                   mock.patch.object(sysctlguard, "attach", lambda cg, fd: calls.append(("attach", cg, fd))),
                   mock.patch.object(sysctlguard, "detach", lambda cg, fd: calls.append(("detach", cg, fd))),
                   mock.patch.object(sysctlguard, "attached", lambda cg: (0, self.attached)),
                   mock.patch.object(bpflsm, "obj_pin", pin),
                   mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: calls.append(("get", path)) or 301),
                   mock.patch.object(bpflsm, "obj_info", lambda fd, size=88: struct.pack("<II", 2, 55).ljust(40, b"\0")
                                     + struct.pack("<Q", load_ns) + b"\0" * 80),
                   mock.patch.object(self.tl.os, "close", lambda fd: None)]
        for p_ in patches:
            p_.start()
            self.addCleanup(p_.stop)
        return calls

    def test_the_sysctl_program_of_the_gate_goes_in_the_root_with_its_own_maps(self):
        import struct
        from arx.modules import bpflsm, sysctlguard
        calls = self.kernel()
        self.assertTrue(self.tl.sysctl_guard())
        self.assertEqual([c[1] for c in calls if c[0] == "map"], [bpflsm.SEC_MAP_SPECS[n][3] for n in sysctlguard.OWN_MAPS])
        self.assertIn(("update", 201, struct.pack("<I", bpflsm.SET_SCHEMA)), calls, "ocupado: decide (vacante, deja todo)")
        self.assertEqual([c for c in calls if c[0] in ("load", "attach", "pin")],
                         [("load", sorted(sysctlguard.OWN_MAPS)), ("attach", 77, 300), ("pin", self.tl.SYSCTL_PIN)])
        self.assertTrue(os.path.basename(self.tl.SYSCTL_PIN).startswith(bpflsm.PIN_PREFIX))

    def test_without_its_pin_it_is_taken_away(self):
        calls = self.kernel(pin_fails=True)
        self.assertFalse(self.tl.sysctl_guard())
        self.assertIn(("detach", 77, 300), calls)

    def test_the_gate_lets_it_go_only_with_its_own_in_place(self):
        from unittest import mock
        calls = self.kernel(attached=[55])
        with mock.patch.object(self.tl.os.path, "lexists", lambda p: True), \
                mock.patch.object(self.tl.os, "unlink", lambda p: calls.append(("unlink", p))):
            self.assertFalse(self.tl.release_sysctl(99), "el del gate (99) aún no está: se queda")
            self.assertNotIn(("detach", 77, 301), calls)
            self.attached = [55, 99]
            self.assertTrue(self.tl.release_sysctl(99))
            self.assertEqual([c for c in calls if c[0] in ("detach", "unlink")],
                             [("detach", 77, 301), ("unlink", self.tl.SYSCTL_PIN)])
            calls.clear()
            self.attached = []
            self.assertTrue(self.tl.release_sysctl(None), "protect off y la retirada: sin más")
            self.assertIn(("unlink", self.tl.SYSCTL_PIN), calls)

    def test_it_counts_while_it_is_in_the_root_and_made_before_the_unit_left(self):
        self.kernel(attached=[55], load_ns=5_000_000)
        self.assertTrue(self.tl.sysctl_held(6_000))
        self.assertFalse(self.tl.sysctl_held(4_000), "hecho después de que saliera la unidad")
        self.attached = [12]
        self.assertFalse(self.tl.sysctl_held(6_000), "ya no está en la raíz")

    def test_the_pins_carry_the_prefix_of_the_sets_and_are_no_set(self):
        from arx.modules import bpflsm
        for path in (self.tl.PIN, self.tl.PROG_PIN, self.tl.LINK_PIN, self.tl.COUNT_PIN):
            name = os.path.basename(path)
            self.assertTrue(name.startswith(bpflsm.PIN_PREFIX), "nadie más lo crea con un gate vivo (sec_name_program)")
            self.assertFalse(name[len(bpflsm.PIN_PREFIX):].isdigit(), "no es el nombre de un conjunto")


class TheGateLetsTheEarlySysctlProgramGo(_Gate):
    """El de arx-tpm-lock sale cuando el del gate está puesto (y lo comprueba al soltarlo), con protect off y al retirar
    Arx."""

    def setUp(self):
        super().setUp()
        self.start()

    def test_with_its_own_on_each_round(self):
        from unittest import mock
        from arx.modules import tpmlock
        released = []
        cg = mock.Mock(state="on", id=99)
        cg.round.return_value = []
        self.k.fg = mock.Mock(cg=cg)
        self.k.fg.round.return_value = []
        with mock.patch.object(tpmlock, "release_sysctl", lambda gate_id: released.append(gate_id)):
            try:
                self.k.sync({"protect": {"enabled": True}})
            except Exception:  # noqa: BLE001 - lo demás del repaso no importa aquí
                pass
            cg.state = "error"
            try:
                self.k.sync({"protect": {"enabled": True}})
            except Exception:  # noqa: BLE001
                pass
        self.assertEqual(released, [99])

    def test_with_protect_off_and_the_removal(self):
        from unittest import mock
        from arx.modules import tpmlock
        for why in ("off", "remove"):
            with self.subTest(why=why):
                released = []
                with mock.patch.object(tpmlock, "release_sysctl", lambda gate_id: released.append(gate_id)):
                    self.k.leave_secrets(why)
                self.assertEqual(released, [None])

    def test_the_uninstall_takes_it_away(self):
        from unittest import mock
        from arx.modules import bpflsm, tpmlock, uninstall
        done = []
        with mock.patch.object(bpflsm, "secret_sets", lambda: []), \
                mock.patch.object(tpmlock, "release_sysctl", lambda gate_id: done.append(("release", gate_id))), \
                mock.patch.object(tpmlock, "_drop", lambda: done.append(("drop",))):
            self.assertIsNone(uninstall._sets({}))
        self.assertEqual(done, [("release", None), ("drop",)])


class _Notify:
    """El socket de notificación de systemd, de verdad (AF_UNIX, datagramas), en un directorio propio."""

    def __init__(self, test):
        import socket
        import tempfile
        from unittest import mock
        d = tempfile.mkdtemp(dir="/tmp")
        test.addCleanup(__import__("shutil").rmtree, d, True)
        self.path = os.path.join(d, "n")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.sock.bind(self.path)
        test.addCleanup(self.sock.close)
        p = mock.patch.dict(os.environ, {"NOTIFY_SOCKET": self.path})
        p.start()
        test.addCleanup(p.stop)

    def got(self):
        import array
        import socket
        self.sock.settimeout(2)
        msg, anc, _flags, _addr = self.sock.recvmsg(256, socket.CMSG_SPACE(4 * 4))
        fds = array.array("i")
        for level, kind, data in anc:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                fds.frombytes(data[:len(data) - len(data) % 4])
        for fd in fds:
            os.close(fd)
        return msg.decode(), len(fds)


class _HalfMap:
    """El mapa `half` de un conjunto, sin núcleo: un diccionario por descriptor."""

    def __init__(self, test):
        from unittest import mock
        from arx.modules import bpflsm
        self.maps = {}

        def elem(cmd, fd, k, v=None, flags=0):
            return self.maps.setdefault(fd, {}).get(k, b"\0" * len(v or b""))

        def update(fd, k, v):
            self.maps.setdefault(fd, {})[k] = bytes(v)
        for p in (mock.patch.object(bpflsm, "_elem", elem), mock.patch.object(bpflsm, "map_update", update)):
            p.start()
            test.addCleanup(p.stop)

    def value(self, fd):
        return self.maps.get(fd, {}).get(b"\0\0\0\0", b"")


class TheSetCarriesItWhenSystemdCannot(_Gate):
    """Sin systemd que lo guarde (sin memfd_secret, o sin FileDescriptorStorePreserve): el gate que se va sin quitar el
    conjunto deja el valor de las dos mitades en su mapa `half` (solo para el gate, el guardián y el relevo
    registrados), con plazo; el gate que llega lo toma del conjunto anotado, lo pone a ceros siempre y lo usa solo en
    plazo y si es el de esta instalación. Mientras lo espera no dice «ya leída»; pasado su plazo, sí."""

    AUTH = bytes(range(32))

    def setUp(self):
        super().setUp()
        from unittest import mock
        from arx.modules import bpflsm, halfstore, selfprotect
        self.sp, self.bl = selfprotect, bpflsm
        self.m = _HalfMap(self)
        self.kept, self.verified, self.ensured = [], {"ok": True}, []
        self.addCleanup(tpmseal._half.update, dict(tpmseal._half))
        tpmseal._half.update(auth=None, done=False, h=None, name=None)

        def verified(auth):
            if self.verified["ok"] is None:
                raise tpmseal.SealUnavailable("busy")
            return self.verified["ok"] and auth == self.AUTH
        for p in (mock.patch.object(halfstore, "keep", lambda v, n=None: self.kept.append(v) or True),
                  mock.patch.object(tpmseal, "half_verified", verified),
                  mock.patch.object(tpmseal, "half_record", lambda p=None: {"done": True})):
            p.start()
            self.addCleanup(p.stop)
        self.start()

    def set_(self, with_half=True):
        sec = self.bl.SecretGuard("/sys/fs/bpf/arx-sec-1", {"half": 41} if with_half else {}, {}, False)
        sec.ensure_maps = lambda names: self.ensured.append(names) or sec.fds.__setitem__("half", 41)
        return sec

    def test_the_map_gives_it_once_and_is_left_at_zeros(self):
        sec = self.set_()
        self.assertTrue(sec.half_put(1000.5, self.AUTH))
        self.assertEqual(sec.half_take(), (1000.5, self.AUTH))
        self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))
        self.assertIsNone(sec.half_take())
        self.assertFalse(self.set_(with_half=False).half_put(1.0, self.AUTH))

    def test_the_guardian_takes_it_out_only_past_its_time(self):
        sec = self.set_()
        sec.half_put(100.0, self.AUTH)
        self.assertIsNone(self.bl.half_take_fd(41, expired_at=99.0))
        self.assertNotEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))
        self.assertEqual(self.bl.half_take_fd(41, expired_at=101.0), (100.0, self.AUTH))
        self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))

    def leave(self, reason, kept=False, preserve=None, jobs=()):
        from unittest import mock
        from arx.modules import tpmlock
        self.left = []
        sec = self.set_()
        tpmseal._half["auth"] = self.AUTH
        show = {"FileDescriptorStorePreserve": preserve} if preserve else {}
        with mock.patch.dict(self.sp._PREPARED, {"half_kept": kept}), \
                mock.patch.object(self.sp, "_systemd_show", lambda unit, props: show), \
                mock.patch.object(self.sp, "systemd_jobs", lambda fresh=False: None if jobs is None else list(jobs)), \
                mock.patch.object(tpmlock, "leave", lambda *a: self.left.append(a) or True), \
                mock.patch.object(tpmlock, "sysctl_guard", lambda: True), \
                mock.patch.object(tpmseal, "_auth_value", lambda create=False: self.disk), \
                mock.patch.object(self.sp, "_boot_clock", lambda: 50.0), \
                mock.patch.object(self.sp.Keeper, "_leave_to_guard", lambda k, sec: None), \
                mock.patch.object(sec, "unpin", lambda: None), mock.patch.object(sec, "vacate", lambda who: None), \
                mock.patch.object(sec, "close", lambda: None):
            self.k._leave_held(sec, reason)
        return self.m.value(41)

    def test_the_gate_that_leaves_puts_it_in_the_set_with_its_time(self):
        import struct
        for reason, until in ((None, 50.0 + self.sp.HALF_RELAY_S), ("window", float("inf")), ("package", float("inf"))):
            with self.subTest(reason=reason):
                got = self.leave(reason)
                self.assertEqual(struct.unpack_from("<d", got)[0], until)
                self.assertEqual(got[8:], self.AUTH)

    def test_not_after_protect_off_or_a_removal_nor_when_systemd_keeps_it(self):
        for reason in ("off", "remove"):
            with self.subTest(reason=reason):
                self.assertEqual(self.leave(reason), b"")
        self.assertEqual(self.leave(None, kept=True, preserve="restart"), b"")
        self.assertNotEqual(self.leave(None, kept=True, preserve="no"), b"", "systemd lo suelta al pararse")
        self.assertNotEqual(self.leave(None, kept=True), b"", "systemd 252: sin FileDescriptorStorePreserve")

    def test_a_pending_stop_makes_systemd_drop_it(self):
        gate = "arx-gate.service"
        for reason in (None, "window", "package"):
            for jobs, kept in (((), True), (((gate, "restart"),), True), (((gate, "start"),), True),
                               ((("arx.service", "stop"),), True), (((gate, "stop"),), False), (None, False)):
                with self.subTest(reason=reason, jobs=jobs):
                    got = self.leave(reason, kept=True, preserve="restart", jobs=jobs)
                    self.assertEqual(got[8:], b"" if kept else self.AUTH)
                    self.assertEqual(len(self.left), 0 if kept or reason is None else 1)
                    self.m.maps.clear()

    def next_left(self, reason, auth=AUTH, disk=b"d" * 32):
        """Lo que queda en el mapa de arx-tpm-lock cuando el gate sale por `reason`."""
        from unittest import mock
        with mock.patch.object(self, "AUTH", auth), mock.patch.object(self, "disk", disk):
            self.leave(reason)
        return self.left

    disk = b"d" * 32

    def test_leaving_for_a_next_gate_it_goes_covered_in_the_map_of_the_early_unit(self):
        for reason in ("soft-reboot", "window", "package"):
            with self.subTest(reason=reason):
                (state, covered, nonce), = self.next_left(reason)
                self.assertEqual(state, "next")
                self.assertNotIn(self.AUTH, covered + nonce)
                self.assertEqual(tpmseal.half_unwrap(b"d" * 32, covered, nonce), self.AUTH)

    def test_only_then_and_only_with_both_values(self):
        for reason in (None, "off", "remove"):
            with self.subTest(reason=reason):
                self.assertEqual(self.next_left(reason), [])
        self.assertEqual(self.next_left("soft-reboot", auth=None), [])
        self.assertEqual(self.next_left("soft-reboot", disk=None), [])

    def arrive(self, put=(None, None), wait=True, use=True, with_half=True):
        from unittest import mock
        sec = self.set_(with_half)
        if put[0] is not None:
            self.m.maps.setdefault(41, {})[b"\0\0\0\0"] = __import__("struct").pack("<d", put[0]) + put[1]
        self.k._half_wait = time.monotonic() + 60 if wait else None
        with mock.patch.object(self.sp, "_boot_clock", lambda: 100.0):
            self.k._half_from_set(sec, use=use)
        return sec

    def events(self, action):
        return [e for e in self.k.events if e["action"] == action]

    def test_the_gate_that_arrives_takes_it_in_time_and_keeps_it_for_the_next(self):
        self.arrive((150.0, self.AUTH))
        self.assertEqual(tpmseal._half["auth"], self.AUTH)
        self.assertEqual((self.k.half_state, self.k._half_wait), ("ok", None))
        self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))
        self.assertEqual(self.kept, [self.AUTH])
        self.assertTrue(self.sp._PREPARED.get("half_kept"))
        self.k._half_wait_due()
        self.assertEqual(self.events("self_tpm_half"), [])

    def test_late_it_is_deleted_without_use_and_then_already_read(self):
        from arx.modules import selfprotect
        self.arrive((99.0, self.AUTH))
        self.assertIsNone(tpmseal._half["auth"])
        self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))
        late = self.events("self_tpm_half_late")
        self.assertEqual(len(late), 1)
        self.assertEqual([x["sev"] for x in selfprotect.findings(late)], ["med"])
        self.k._half_wait = time.monotonic() - 1
        self.k._half_wait_due()
        self.assertEqual([e["state"] for e in self.events("self_tpm_half")], ["locked"])

    def test_a_value_that_is_not_this_installations_is_not_taken(self):
        self.verified["ok"] = False
        self.arrive((150.0, self.AUTH))
        self.assertIsNone(tpmseal._half["auth"])
        self.assertIsNotNone(self.k._half_wait)

    def test_with_the_tpm_busy_it_is_checked_again_on_the_next_round(self):
        self.verified["ok"] = None
        self.arrive((150.0, self.AUTH))
        self.assertIsNone(tpmseal._half["auth"])
        self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE), "fuera del núcleo igual")
        self.verified["ok"] = True
        self.k._half_pending_again()
        self.assertEqual(tpmseal._half["auth"], self.AUTH)

    def test_not_waiting_or_without_a_state_to_believe_it_only_goes(self):
        for kw in ({"wait": False}, {"use": False}):
            with self.subTest(**kw):
                tpmseal._half["auth"] = None
                self.arrive((150.0, self.AUTH), **kw)
                self.assertIsNone(tpmseal._half["auth"])
                self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))

    def test_a_set_from_before_gets_the_map_with_its_schema(self):
        """Un conjunto de esquema anterior no lleva `half`: lo crea el gate registrado al subirle el esquema
        (SEC_NEW_MAPS[HALF_SCHEMA]), con IDS_ANY_FD en «ids» antes de fijarlo."""
        import struct
        from unittest import mock
        made = iter(range(60, 70))
        sec = self.bl.SecretGuard("/sys/fs/bpf/arx-sec-1", {"ids": 5}, {}, False)
        sec.schema = self.bl.HALF_SCHEMA - 1
        pinned = []
        with mock.patch.object(self.bl, "map_create", lambda *a, **k: next(made)), \
                mock.patch.object(self.bl, "map_info", lambda fd: {"id": 900 + fd}), \
                mock.patch.object(self.bl, "replace_pin", lambda fd, path: pinned.append(path)):
            sec.ensure_maps()
        self.assertIn("half", sec.fds)
        self.assertEqual(pinned[0], "/sys/fs/bpf/arx-sec-1/half")
        self.assertEqual(self.m.maps[5][struct.pack("<I", 900 + sec.fds["half"])], struct.pack("<I", self.bl.IDS_ANY_FD))
        self.assertEqual(self.bl.SEC_NEW_MAPS[self.bl.HALF_SCHEMA], ("half",))
        self.assertEqual(self.bl.HALF_SCHEMA, 17, "el mapa llega con este esquema")

    def test_only_from_the_recorded_set_and_with_a_state_to_believe(self):
        from unittest import mock
        calls = []
        sec = self.set_()
        self.k.sec = sec
        with mock.patch.object(self.sp.Keeper, "_half_from_set", lambda k, s, use=True: calls.append(use)), \
                mock.patch.object(self.sp.Keeper, "_record_set", lambda k, sec=None: True), \
                mock.patch.object(self.sp.Keeper, "_mark_made", lambda k, sec: None), \
                mock.patch.object(self.sp, "recorded_set_ok", lambda path, rec: None):
            self.k._auth_recheck = None
            self.k.auth_seal = None
            self.k._check_adopted()
            self.k.sec, self.k.auth_seal = sec, "forged"
            self.k._check_adopted()
        self.assertEqual(calls, [True, False])

    def test_already_read_waits_for_the_set_only_if_a_gate_of_this_boot_had_one(self):
        self.sp._PREPARED["half"] = {"state": "locked"}
        early = []
        self.k._half_at_start(early, relay=True)
        self.assertEqual(early, [])
        self.assertIsNotNone(self.k._half_wait)
        self.k._half_at_start(early, relay=False)
        self.assertEqual([e["state"] for e in early], ["locked"])

    def test_each_round_of_the_gate_looks_at_its_time(self):
        self.k._half_wait = time.monotonic() - 1
        try:
            self.k.sync({"protect": {"enabled": True}})
        finally:
            self.k._half_wait = None
        self.assertEqual([e["state"] for e in self.events("self_tpm_half")], ["locked"])

    def test_the_guardian_deletes_it_past_its_time_and_says_it_once(self):
        from unittest import mock
        sec = self.set_()
        sec.half_put(100.0, self.AUTH)
        asked = []
        with mock.patch.object(self.bl, "secret_sets", lambda: ["/sys/fs/bpf/arx-sec-1", "/sys/fs/bpf/arx-sec-2"]), \
                mock.patch.object(self.sp, "_guard_registered", lambda path: path.endswith("-1")), \
                mock.patch.object(self.bl, "obj_get", lambda path, flags=0: asked.append(path) or 41), \
                mock.patch.object(self.sp.os, "close", lambda fd: None), \
                mock.patch.dict(self.sp._half_expired, {"at": None, "told": None}):
            with mock.patch.object(self.sp, "_boot_clock", lambda: 99.0):
                self.assertEqual(self.sp.half_relay_findings(), [])
            with mock.patch.object(self.sp, "_boot_clock", lambda: 101.0):
                found = self.sp.half_relay_findings()
                self.assertEqual([x["sev"] for x in found], ["high"])
                self.assertEqual(self.sp.half_relay_findings(), [])
        self.assertEqual(self.m.value(41), bytes(self.bl.HALF_VALUE))
        self.assertEqual(set(asked), {"/sys/fs/bpf/arx-sec-1/half"}, "sin registro no se pide (se contaría)")


class PID1IsNotAttachedWhileItHoldsTheValue(unittest.TestCase):
    """El programa de ptrace mira en `protect` la clave PID1_HOLDS (ningún tgid la tiene) para PID 1: el inmediato con
    que la escribe en la pila es esa misma palabra de 32 bits."""

    def test_the_key_it_looks_up_is_the_one_the_gate_writes(self):
        import struct
        from arx.modules import bpflsm
        code = bpflsm.ptrace_program({"kill": 1, "ptrace": 2, "tgid": 2348}, 3, 4, 5)
        words = []
        for i in range(len(code) // 8):
            op, regs, off, imm = struct.unpack_from("<BBhi", code, 8 * i)
            if op == 0x62 and regs & 0x0F == 10 and off == -4:      # BPF_ST | BPF_MEM | BPF_W, en la pila
                words.append(imm & 0xFFFFFFFF)
        self.assertIn(bpflsm.PID1_HOLDS, words)
        self.assertEqual(struct.unpack("<I", struct.pack("<I", bpflsm.PID1_HOLDS))[0], 0xFFFFFFFF)


class TheNextGateOfThisBootGetsItFromSystemd(unittest.TestCase):
    """halfstore: el valor, en memoria memfd_secret, guardado en el FDSTORE de arx-gate.service y devuelto al gate
    siguiente en LISTEN_FDS; quitado con protect off y al retirar Arx."""

    def test_stored_with_its_name_and_forgotten(self):
        from unittest import mock
        from arx.modules import halfstore
        n = _Notify(self)
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        with mock.patch.object(halfstore, "create", lambda value: w):
            self.assertTrue(halfstore.keep(b"k" * 32))
        self.assertEqual(n.got(), ("FDSTORE=1\nFDNAME=arx-tpm-half", 1))
        self.assertTrue(halfstore.forget())
        self.assertEqual(n.got(), ("FDSTOREREMOVE=1\nFDNAME=arx-tpm-half", 0))

    def test_without_secret_memory_nothing_is_stored(self):
        from unittest import mock
        from arx.modules import halfstore
        n = _Notify(self)
        with mock.patch.object(halfstore, "create", lambda value: None):
            self.assertFalse(halfstore.keep(b"k" * 32))
        n.sock.settimeout(0.2)
        with self.assertRaises(OSError):
            n.sock.recv(64)

    def test_what_systemd_gives_back_is_found_by_its_name_and_only_for_this_process(self):
        from unittest import mock
        from arx.modules import halfstore
        env = {"LISTEN_PID": str(os.getpid()), "LISTEN_FDS": "2", "LISTEN_FDNAMES": "otro:arx-tpm-half"}
        with mock.patch.dict(os.environ, env):
            self.assertEqual(halfstore.received(), [(halfstore.FDNAME, 4)])
        with mock.patch.dict(os.environ, {**env, "LISTEN_PID": "1"}):
            self.assertEqual(halfstore.received(), [])
        with mock.patch.dict(os.environ, {**env, "LISTEN_FDNAMES": "otro:otro"}):
            self.assertEqual(halfstore.received(), [])


class TheGateUsesWhatTheGateBeforeKept(_Halves):
    def setUp(self):
        super().setUp()
        from unittest import mock
        from arx.modules import selfprotect
        p = mock.patch.object(selfprotect, "_half_create_here", lambda: True)      # la autoprotección, puesta
        p.start()
        self.addCleanup(p.stop)

    def test_a_restart_or_a_crash_keeps_it_without_reading_the_tpm(self):
        from unittest import mock
        from arx.modules import halfstore, selfprotect
        self.assertEqual(selfprotect.half_prepare()["state"], "created")
        auth = tpmseal._half["auth"]
        tpmseal._half.update(auth=None)                                     # el gate siguiente, mismo arranque
        with mock.patch.object(halfstore, "take", lambda: [(halfstore.FDNAME, auth)]), \
                mock.patch.object(halfstore, "keep", lambda value, name=None: self.fail("ya estaba guardado")):
            got = selfprotect.half_prepare()
        self.assertEqual(got, {"state": "ok", "from": "store"})
        self.assertEqual(tpmseal._half["auth"], auth)

    def test_a_map_of_the_early_unit_after_a_gate_took_its_own_is_dropped_and_said(self):
        from unittest import mock
        from arx.modules import halfstore, selfprotect, tpmlock
        selfprotect.half_prepare()
        auth = tpmseal._half["auth"]
        tpmseal._half.update(auth=None)
        dropped = []
        with mock.patch.object(halfstore, "take", lambda: [(halfstore.FDNAME, auth)]), mock.patch.object(tpmlock, "present", lambda: True), \
                mock.patch.object(tpmlock, "_drop", lambda: dropped.append(1)):
            got = selfprotect.half_prepare()
        self.assertEqual((got["state"], got["from"]), ("ok", "store+map"))
        self.assertEqual(dropped, [1])

    def test_with_a_foreign_drop_in_what_systemd_gives_back_is_not_taken(self):
        from unittest import mock
        from arx.modules import halfstore, selfprotect
        selfprotect.half_prepare()
        auth = tpmseal._half["auth"]
        tpmseal._half.update(auth=None)
        with mock.patch.object(halfstore, "take", lambda: [(halfstore.FDNAME, auth)]), \
                mock.patch.object(selfprotect, "unit_foreign",
                                  lambda unit, *a, **k: (["/run/systemd/system/arx-gate.service.d/x.conf"], [])):
            got = selfprotect.half_prepare()
        self.assertEqual(got["state"], "locked")                            # ya leído en este arranque, y no se fía
        self.assertIsNone(tpmseal._half["auth"])

    def test_kept_by_someone_else_it_is_replaced(self):
        from unittest import mock
        from arx.modules import halfstore, selfprotect
        selfprotect.half_prepare()
        tpmseal._half.update(auth=None)
        with mock.patch.object(halfstore, "take", lambda: [(halfstore.FDNAME, os.urandom(32))]):
            self.assertEqual(selfprotect.half_prepare()["state"], "replaced")

    def test_read_from_the_tpm_it_is_kept_for_the_next(self):
        from unittest import mock
        from arx.modules import halfstore, selfprotect
        kept = []
        with mock.patch.object(halfstore, "keep", lambda value, name=None: kept.append(value) or True):
            got = selfprotect.half_prepare()
        self.assertEqual((got["state"], got["kept"]), ("created", True))
        self.assertEqual(kept, [tpmseal._half["auth"]])


class TheDerivation(unittest.TestCase):
    def test_both_halves_and_the_name_matter(self):
        d, h, n = b"d" * 32, b"h" * 32, b"\0\x0b" + b"n" * 32
        a = tpmseal.half_auth(d, h, n)
        self.assertEqual(len(a), 32)
        for other in ((b"D" * 32, h, n), (d, b"H" * 32, n), (d, h, b"\0\x0b" + b"N" * 32)):
            self.assertNotEqual(tpmseal.half_auth(*other), a)
        self.assertNotEqual(tpmseal.half_proof(a), tpmseal.half_proof(tpmseal.half_auth(d, b"H" * 32, n)))
        with self.assertRaises(ValueError):
            tpmseal.half_auth(b"short", h, n)


if __name__ == "__main__":
    unittest.main()
