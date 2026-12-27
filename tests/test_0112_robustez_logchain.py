"""0.1.2 · robustez · el registro sellado con el disco lleno (04-A1) y su rotación encadenada (04-M9).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import logchain, logcursor, response  # noqa: E402

T0 = 1_780_000_000.0   # 2026-05-28



# 0.1.2 · lim-confianza (L3-7): estas pruebas son de la retención por BORRADO (lo de antes de 0.1.2, que sigue con
# log_keep_compact_mb 0); la compactación, que es lo que hace Arx por defecto, tiene las suyas en
# test_0112_lim_confianza_retencion.
_by_deletion = mock.patch.object(logchain, "COMPACT_KEEP_BYTES", 0)


def setUpModule():
    _by_deletion.start()


def tearDownModule():
    _by_deletion.stop()

class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.state = os.environ["ARX_STATE_DIR"]
        self.log = response._incidents_path()
        logchain._queue.clear()
        logchain._queue_dropped[0] = 0
        logchain._rot_backoff.update(fails=0, until=0.0)
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
        config._unwritable_paths.clear()
        config._overlay.clear()
        config.degrade_when_unwritable(False)   # como la CLI, salvo donde la prueba lo pida
        self.addCleanup(config.degrade_when_unwritable, False)
        self.addCleanup(logchain._queue.clear)

    def rows(self, path=None):
        # 0.1.2 · lim-confianza (L3-2): los cierres de época del sello público (`log_epoch`) son líneas de la cadena que
        # no son de estas pruebas (aparecen cuando el reloj de la prueba salta más de una hora). 0.1.3: ni la que cuenta
        # los sellos hechos que no llegaron al registro (test_013_registro_cadena mira que haya una por episodio)
        with open(path or self.log, "rb") as f:
            return [r for r in (json.loads(x) for x in f.read().splitlines()) if r.get("kind") not in ("log_epoch", "log_seal_gap")]

    def add(self, detail, now=T0, **kw):
        return logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": detail, **kw}, now=now)


class DiskFull(Base):
    def test_a_short_write_is_undone_and_the_next_line_is_not_a_false_tamper(self):
        """Antes: con el disco lleno `write` dejaba media línea sin salto; la siguiente escritura la veía como «alguien
        escribió en el registro» (log_tamper crítico falso) y la cadena quedaba rota."""
        self.add("a")
        size = os.path.getsize(self.log)
        with FullDisk(self.state, free=12):
            with self.assertRaises(OSError):
                self.add("b" * 200)
        self.assertEqual(os.path.getsize(self.log), size)          # nada a medias
        info = self.add("c")
        self.assertFalse(info["tamper"])
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual([r["detail"] for r in self.rows()], ["a", "c"])

    def test_record_waits_in_memory_and_writes_in_order_when_there_is_room(self):
        config.degrade_when_unwritable(True)   # el servicio
        self.add("antes")
        with FullDisk(self.state, free=0):
            for d in ("uno", "dos", "tres"):
                self.assertEqual(logchain.record(self.log, {"kind": "incident", "sev": "high", "detail": d}),
                                 {"queued": True})
        self.assertEqual(logchain.queued()["waiting"], 3)
        self.assertIsNotNone(config.unwritable()["since"])
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "cuatro"})
        rows = self.rows()
        self.assertEqual([r["detail"] for r in rows], ["antes", "uno", "dos", "tres", "cuatro"])
        self.assertTrue(all(r.get("late") for r in rows[1:4]))
        self.assertFalse(rows[4].get("late"))
        self.assertEqual(logchain.queued()["waiting"], 0)
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_the_queue_is_bounded_and_what_was_lost_is_said(self):
        config.degrade_when_unwritable(True)   # el servicio
        self.add("antes")
        with mock.patch.object(logchain, "QUEUE_MAX", 2), FullDisk(self.state, free=0):
            for i in range(5):
                logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": f"n{i}"})
            self.assertEqual(logchain.queued(), {"waiting": 2, "dropped": 3, "repeats": 0})
        self.assertEqual(logchain.flush_queued(self.log), 3)
        rows = self.rows()
        self.assertEqual(rows[1]["kind"], "log_queue_overflow")
        self.assertEqual(rows[1]["dropped"], 3)
        self.assertEqual([r["detail"] for r in rows[2:]], ["n3", "n4"])   # lo más nuevo es lo que se guardó
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_response_record_never_raises_with_the_disk_full(self):
        """El incidente de un bloqueo que vence (expire_blocks) lanzaba OSError fuera del try del bucle: muerte y bucle
        de reinicios cada 10 s."""
        config.degrade_when_unwritable(True)   # el servicio
        self.add("antes")
        with FullDisk(self.state, free=0):
            response.record({"kind": "block_expired", "sev": "info", "detail": "1.2.3.4"})
        self.assertEqual(logchain.queued()["waiting"], 1)

    def test_a_line_whose_state_does_not_fit_is_never_written(self):
        """Corte 0: logchain.json no cabe (el estado se prepara ANTES de la línea): la línea no se añade, sin nada que
        deshacer (el núcleo no deja a una orden vaciar el registro), y espera en la cola."""
        self.add("a")
        size = os.path.getsize(self.log)
        config.degrade_when_unwritable(True)
        real = config.prepare_json

        def no_room(path, data):
            if str(path).endswith("logchain.json"):
                raise OSError(28, "No space left on device", str(path))
            return real(path, data)
        with mock.patch.object(config, "prepare_json", no_room):
            self.assertEqual(logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "b"}),
                             {"queued": True})
        self.assertEqual(os.path.getsize(self.log), size)
        config._note_written()
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "c"})
        self.assertEqual([r["detail"] for r in self.rows()], ["a", "b", "c"])
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_cut_after_the_state_is_ready_and_before_the_line(self):
        """Corte 1: el estado preparado y la línea sin escribir: ni línea ni estado nuevo; el temporal, fuera."""
        self.add("a")
        size = os.path.getsize(self.log)
        made = []
        real = config.prepare_json

        def spy(path, data):
            got = real(path, data)
            made.append(got.tmp)
            return got
        with mock.patch.object(config, "prepare_json", spy), \
                mock.patch.object(logchain, "_write_all", side_effect=OSError(5, "Input/output error")):
            with self.assertRaises(OSError):
                logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "b"})
        self.assertEqual(os.path.getsize(self.log), size)
        self.assertTrue(made and not any(os.path.exists(t) for t in made), "el temporal del estado no se queda")
        logchain.record(self.log, {"kind": "incident", "sev": "low", "detail": "c"})
        self.assertEqual([r["detail"] for r in self.rows()], ["a", "c"])
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_cut_between_the_line_and_its_state(self):
        """Corte 2: la línea escrita y su estado sin poner (un kill antes del rename): la siguiente escritura la adopta,
        porque encadena con el estado de antes; nada dice que alguien tocó el registro."""
        self.add("a")
        with mock.patch.object(config.Prepared, "commit", lambda self, sync=True: None):     # el proceso muere antes del rename
            logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "b"})
        info = logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "c"})
        self.assertFalse(info.get("tamper"), info)
        self.assertEqual([r["detail"] for r in self.rows()], ["a", "b", "c"])
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertFalse([r for r in self.rows() if r.get("kind") == "log_tamper"])

    def test_the_key_waits_while_nothing_can_be_written(self):
        self.add("a", now=T0)
        ep = logchain._read_key()[0]
        config.note_unwritable(self.log, OSError(28, "full"))
        logchain.tick(now=T0 + 2 * logchain.EPOCH_S, path=self.log)
        self.assertEqual(logchain._read_key()[0], ep)
        config._note_written()
        logchain.tick(now=T0 + 2 * logchain.EPOCH_S + 1, path=self.log)
        self.assertEqual(logchain._read_key()[0], ep + 1)
        self.assertTrue(logchain.verify(self.log)["ok"])

    def test_adopted_own_lines_do_not_make_the_key_advance_ahead_of_the_state(self):
        """Una línea propia escrita cuyo estado no se pudo guardar se adopta en la escritura siguiente. Si en esa misma
        escritura la llave avanzaba y el estado tampoco cabía, la siguiente veía la línea adoptada con la época vieja
        y la llave nueva: «alguien escribió en el registro» (falso)."""
        self.add("a", now=T0)
        saved = json.loads(open(logchain._state_path()).read())
        self.add("b", now=T0 + 10)
        with open(logchain._state_path(), "w") as f:
            json.dump(saved, f)          # como si el estado de «b» no se hubiera podido guardar
        config._last_written.clear()
        logchain.tick(now=T0 + 2 * logchain.EPOCH_S, path=self.log)   # adopta «b»; la llave no avanza aquí
        info = self.add("c", now=T0 + 2 * logchain.EPOCH_S + 5)
        self.assertFalse(info["tamper"])
        self.assertTrue(logchain.verify(self.log)["ok"])


class _QueueOrderBase(Base):
    def setUp(self):
        super().setUp()
        config.degrade_when_unwritable(True)
        self.add("antes")
        with config.locked():   # el fichero del cerrojo ya existe en un servidor (lo crea la primera vuelta)
            pass


class QueueOrder(_QueueOrderBase):
    def test_r7_outside_the_service_record_fails_loudly(self):
        """Revisión R7 (poc5): en la CLI o un gancho de dpkg el incidente se quedaba en una cola que moría con el
        proceso; ahora lanza, como antes."""
        config.degrade_when_unwritable(False)
        with FullDisk(self.state, free=0):
            with self.assertRaises(OSError):
                response.record({"kind": "upgrade_permit_used", "sev": "high", "detail": "x"})
        self.assertEqual(logchain.queued()["waiting"], 0)

    def test_r8_a_chain_failure_does_not_block_the_queue(self):
        """Revisión R8 (poc8): con cola pendiente, un fallo de la cadena que no es de disco hacía perder todo lo nuevo."""
        with FullDisk(self.state, free=0):
            response.record({"kind": "a", "sev": "high", "detail": "en cola"})
        real = logchain.append
        calls = {"n": 0}

        def broken(path, entry, now=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ValueError("la cadena falla")
            return real(path, entry, now)
        with mock.patch.object(logchain, "append", broken):
            response.record({"kind": "b", "sev": "high", "detail": "nuevo"})
        kinds = [r["kind"] for r in self.rows()]
        self.assertEqual(kinds[-2:], ["a", "b"])
        self.assertEqual(logchain.queued()["waiting"], 0)

    def test_r10_a_lock_that_does_not_come_queues_instead_of_writing_unsealed(self):
        with mock.patch.object(logchain, "append", side_effect=config.LockTimeout(110, "cerrojo")):
            self.assertEqual(logchain.record(self.log, {"kind": "a", "sev": "high", "detail": "x"}), {"queued": True})
        self.assertNotIn('"error"', open(self.log).read())
        logchain.flush_queued(self.log)
        self.assertEqual(self.rows()[-1]["kind"], "a")


class QueueFlood(_QueueOrderBase):
    def test_r2_a_block_that_expires_every_sweep_never_pushes_out_the_serious_incident(self):
        """Revisión R2 (poc6): con el disco lleno, un bloqueo vencido que no se puede quitar de active_blocks.json
        vencía otra vez en cada barrido; 300 barridos dejaban 256 `block_expired` y echaban el `reverse_shell` crítico."""
        config.write_json(response._blocks_path(), [{"fp": "abc", "detail": "1.2.3.4 blocked",
                                                     "expires_at": "2026-01-01T00:00:00+00:00",
                                                     "revert": {"type": "ip", "ip": "1.2.3.4"}}])
        with FullDisk(self.state, free=0):
            response.record({"kind": "reverse_shell", "sev": "crit", "detail": "incidente grave"})
            for _ in range(300):
                response.expire_blocks()
        kinds = [i["entry"]["kind"] for i in logchain._queue]
        self.assertIn("reverse_shell", kinds)
        self.assertLessEqual(kinds.count("block_expired"), 1)

    def test_r2_repeats_are_grouped_and_written_once_with_a_count(self):
        with FullDisk(self.state, free=0):
            for _ in range(50):
                response.record({"kind": "auth_bruteforce", "sev": "high", "detail": "203.0.113.9",
                                 "fp_key": "bf|203.0.113.9"})
        self.assertEqual(logchain.queued()["waiting"], 1)
        self.assertEqual(logchain.queued()["repeats"], 49)
        logchain.flush_queued(self.log)
        rows = self.rows()
        self.assertEqual(rows[-1]["repeats"], 50)
        self.assertTrue(rows[-1]["late"])

    def test_r2_full_queue_never_drops_serious_for_minor(self):
        with mock.patch.object(logchain, "QUEUE_MAX", 3), FullDisk(self.state, free=0):
            for i in range(3):
                logchain.record(self.log, {"kind": "x", "sev": "crit", "detail": f"grave {i}"})
            logchain.record(self.log, {"kind": "y", "sev": "low", "detail": "leve"})
            self.assertEqual([i["entry"]["detail"] for i in logchain._queue], ["grave 0", "grave 1", "grave 2"])
            logchain.record(self.log, {"kind": "z", "sev": "crit", "detail": "otro grave"})
        self.assertEqual(logchain.queued()["dropped"], 2)
        details = [i["entry"]["detail"] for i in logchain._queue]
        self.assertEqual(len(details), 3)
        self.assertNotIn("leve", details)

    def test_r2_a_finding_is_new_once_with_the_disk_full(self):
        """Revisión R2/G2 (poc7, diskfull_repeat): findings.json no se guardaba y el mismo hallazgo salía «nuevo» en
        cada barrido: aviso, registro y consulta al modelo cada vez."""
        config.write_json(response._findings_path(), {})
        f = {"kind": "executables", "sev": "high", "item": "/tmp/.x/miner", "detail": "new executable /tmp/.x/miner",
             "target": {"exe": "/tmp/.x/miner"}}
        g = {"sev": "high", "kind": "login_users", "item": "root@198.51.100.8", "detail": "acceso nuevo root",
             "fp_key": "login|root@198.51.100.8"}
        with FullDisk(self.state, free=0):
            self.assertEqual([response.handle(dict(f))["new"] for _ in range(5)], [True, False, False, False, False])
            self.assertEqual([response.handle(dict(g))["new"] for _ in range(4)], [True, False, False, False])
        self.assertEqual([response.handle(dict(f))["new"] for _ in range(2)], [False, False])
        config.flush_overlays()                       # el guardián lo hace en cada vuelta
        on_disk = json.loads(open(response._findings_path()).read())
        self.assertIn(response.fingerprint(f), on_disk)
        self.assertIn(response.fingerprint(g), on_disk)


class _RotationBase(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.multiple(logchain, ROTATE_BYTES=2100, ROTATE_MIN_BYTES=900, ROTATE_KEEP=12)
        p.start()
        self.addCleanup(p.stop)

    def fill(self, n, start=0, now=T0):
        for i in range(start, start + n):
            self.add(f"cosa {i:03d}", now=now + i)


class Rotation(_RotationBase):
    def test_the_log_is_set_aside_and_the_chain_goes_on_in_a_new_file(self):
        self.fill(12)
        rotated = logchain.rotated_files(self.log)
        self.assertEqual(len(rotated), 1)
        first = self.rows()[0]
        chain = first["logchain"]
        last_old = self.rows(rotated[0])[-1]
        self.assertEqual(chain["prev"], logchain.head_of(last_old))
        self.assertEqual(chain["seq"], last_old["logchain"]["seq"] + 1)
        self.assertEqual(chain["cont"]["file"], rotated[0].name)
        self.assertEqual(chain["cont"]["bytes"], os.path.getsize(rotated[0]))
        self.assertNotIn("id", chain)          # no es una cadena nueva: es la misma que sigue
        self.assertEqual(os.stat(rotated[0]).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.log).st_mode & 0o777, 0o600)
        rep = logchain.verify(self.log)                     # solo el actual: empieza a media cadena
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["continued_from"]["file"], rotated[0].name)
        rep = logchain.verify(self.log, history=True)       # todo: una sola cadena
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["sealed"], 12)
        self.assertEqual(rep["files"], [rotated[0].name, "incidents.jsonl"])

    def test_a_witness_reading_line_by_line_sees_one_continuous_chain(self):
        """El testigo recibe las líneas una a una: el cambio de fichero no es más que la siguiente línea (y uno de una
        versión anterior, que no conoce `cont`, tampoco ve nada raro)."""
        self.add("a")
        anchor = logchain.anchor()
        v = logchain.Verifier({anchor["ep"]: bytes.fromhex(anchor["key"])}, keys_for=anchor["id"],
                              chain_id=anchor["id"], seq=anchor["seq"], head=anchor["head"])
        self.fill(25, start=1)
        n = 0
        for f in [*logchain.rotated_files(self.log), self.log]:
            for raw in open(f, "rb").read().splitlines():
                if json.loads(raw)["logchain"]["seq"] <= anchor["seq"]:
                    continue
                n += 1
                v.feed(raw, n)
        v.finish()
        self.assertEqual(v.problems, [])
        self.assertEqual(v.mac_ok, 25)

    @mock.patch.multiple(logchain, ROTATE_BYTES=100_000, ROTATE_MIN_BYTES=1400)
    def test_the_month_sets_aside_only_a_log_that_weighs_something(self):
        later = T0 + 40 * 86400
        self.add("pequeño", now=T0)
        # 0.1.2 · lim-confianza (L3-2): la primera escritura del mes siguiente cierra la época con su certificado
        # (`log_epoch`); se cierra aquí, y el umbral cuenta esa línea, para que la prueba siga midiendo lo mismo
        size0 = os.path.getsize(self.log)
        logchain.tick(T0 + logchain.EPOCH_S + 1, self.log)
        pt = mock.patch.object(logchain, "ROTATE_MIN_BYTES", 1400 + os.path.getsize(self.log) - size0)
        pt.start()
        self.addCleanup(pt.stop)
        for i in range(3):      # otro mes, pero el fichero aún pesa menos que ROTATE_MIN_BYTES
            self.add(f"otro mes {i}", now=later + i)
        self.assertEqual(logchain.rotated_files(self.log), [])
        self.assertGreaterEqual(os.path.getsize(self.log), 1400)
        self.add("rota", now=later + 10)                      # ya pesa: el cambio de mes lo aparta
        self.assertEqual(len(logchain.rotated_files(self.log)), 1)
        for i in range(6):      # el mismo mes: aunque pese, no se vuelve a apartar
            self.add(f"mismo mes {i}", now=later + 20 + i)
        self.assertEqual(len(logchain.rotated_files(self.log)), 1)
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])

    def test_old_set_aside_files_are_removed_and_it_is_said(self):
        with mock.patch.object(logchain, "ROTATE_KEEP", 2):
            self.fill(60)
        rotated = logchain.rotated_files(self.log)
        self.assertEqual(len(rotated), 2)
        said = [r for f in [*rotated, self.log] for r in self.rows(f) if r.get("kind") == "log_rotated"]
        self.assertTrue(said and said[-1]["removed"])
        rep = logchain.verify(self.log, history=True)       # lo más viejo que queda empieza a media cadena
        self.assertTrue(rep["ok"], rep["problems"])

    def test_a_cut_after_the_swap_finishes_the_rotation_without_a_false_tamper(self):
        self.fill(4)
        st = logchain._load_state()
        real = logchain._save_quietly
        calls = []

        def lose_final(s):
            calls.append(s)
            if not s.get("rotating") and len(calls) == 1:
                return None          # el corte: el estado definitivo no llegó al disco
            return real(s)
        with mock.patch.object(logchain, "_save_quietly", lose_final), \
                mock.patch.object(logchain, "ROTATE_BYTES", os.path.getsize(self.log)):
            self.add("rota")
        self.assertEqual(len(logchain.rotated_files(self.log)), 1)
        pending = logchain._load_state()
        self.assertEqual(pending["rotating"]["seq"], st["seq"] + 1)   # el disco aún dice el fichero de antes
        self.assertEqual(pending["seq"], st["seq"])
        real({**pending, "keep_gap_told": 0})                # dicho del fichero que se apartó: no vale para el nuevo
        info = self.add("después")
        self.assertFalse(info["tamper"])
        self.assertFalse(logchain._load_state().get("rotating"))
        self.assertNotIn("keep_gap_told", logchain._load_state())
        rep = logchain.verify(self.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_a_cut_before_the_swap_leaves_nothing_behind(self):
        self.fill(4)
        real_replace = os.replace

        def cut(src, dst, *a, **kw):
            if ".rot." in os.fspath(src):
                raise OSError(5, "corte")
            return real_replace(src, dst, *a, **kw)
        with mock.patch.object(os, "replace", cut), \
                mock.patch.object(logchain, "ROTATE_BYTES", os.path.getsize(self.log)):
            self.fill(4, start=4)
        self.assertEqual(logchain.rotated_files(self.log), [])
        self.assertFalse([n for n in os.listdir(self.state) if ".rot." in n])
        self.assertFalse(logchain._load_state().get("rotating"))
        rep = logchain.verify(self.log)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertGreater(logchain._rot_backoff["until"], 0)   # R12: no se reintenta en cada línea (SHA de 32 MiB)
        logchain._rot_backoff.update(fails=0, until=0.0)         # pasó la espera
        with mock.patch.object(logchain, "ROTATE_BYTES", os.path.getsize(self.log)):
            self.add("ahora sí")                            # y la siguiente vez rota bien
        self.assertEqual(len(logchain.rotated_files(self.log)), 1)
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])

    def test_a_cursor_finishes_the_set_aside_file_before_moving_on(self):
        """Un testigo o un exportador que iba por la mitad cuando se rotó: termina el apartado y sigue en el nuevo,
        sin perder ni repetir una línea."""
        self.fill(3)
        cur = logcursor.end_position(self.log)
        cur = dict(cur)
        cur["offset"] = 0
        cur["tail"] = None
        cur["seq"] = None
        self.fill(20, start=3)
        self.assertTrue(logchain.rotated_files(self.log))
        seen = []
        for _ in range(50):
            c = logcursor.revalidate(cur, self.log)
            lines, new_off, last_seq, _ = logcursor.read_batch(c.get("path") or self.log, c["offset"], 4)
            if not lines:
                if c.get("path"):
                    cur = {**cur, "offset": new_off, "ino": c["ino"]}
                    continue
                break
            seen += [json.loads(x)["detail"] for x in lines]
            cur = {"offset": new_off, "seq": last_seq, "id": c.get("id"), "ino": c["ino"],
                   "tail": logcursor.tail_hash(lines[-1].encode())}
        self.assertEqual(seen, [f"cosa {i:03d}" for i in range(23)])


class RotationTamper(_RotationBase):
    def test_editing_or_removing_a_set_aside_file_is_seen(self):
        self.fill(30)
        rotated = logchain.rotated_files(self.log)
        self.assertGreaterEqual(len(rotated), 3)
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])
        data = open(rotated[1], "rb").read().replace(b"cosa", b"COSA", 1)
        with open(rotated[1], "wb") as f:
            f.write(data)
        rep = logchain.verify(self.log, history=True)
        self.assertFalse(rep["ok"])
        self.assertTrue(any(p.get("file") == rotated[2].name for p in rep["problems"]), rep["problems"])
        os.unlink(rotated[1])
        rep = logchain.verify(self.log, history=True)
        self.assertFalse(rep["ok"])                         # el siguiente no ancla al que queda delante


class Tail(Base):
    def test_recent_reads_from_the_end_like_reading_everything(self):
        for i in range(300):
            self.add(f"cosa {i}", now=T0 + i)
        everything = self.rows()
        self.assertEqual([e["detail"] for e in logcursor.recent(self.log, n=15)],
                         [e["detail"] for e in everything[-15:]])
        self.assertEqual(len(logcursor.recent(self.log, n=1000)), 300)

    def test_a_half_written_last_line_and_a_huge_line_are_skipped(self):
        with open(self.log, "wb") as f:
            f.write(b'{"detail": "uno"}\n{"detail": "dos"}\n{"detail": "a medias')
        self.assertEqual([e["detail"] for e in logcursor.recent(self.log, n=5, history=False)], ["uno", "dos"])
        self.assertEqual(len(list(logcursor.iter_back(self.log, block=7))), 2)
        with open(self.log, "ab") as f:
            f.write(b"\n" + b"x" * 400 + b"\n" + b'{"detail": "tres"}\n')
        with mock.patch.object(logchain, "MAX_LINE", 50):
            raws = list(logcursor.iter_back(self.log, block=16))
        self.assertTrue(all(len(r) <= 50 for r in raws))       # memoria acotada: la de 400 bytes no se junta
        self.assertEqual(raws, [b'{"detail": "tres"}', b'{"detail": "a medias', b'{"detail": "dos"}',
                                b'{"detail": "uno"}'])

    def test_since_stops_at_the_window_but_not_at_a_late_line(self):
        def iso(t):
            return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t))
        for i, t in enumerate((T0, T0 + 100, T0 + 200)):
            logchain.append(self.log, {"at": iso(t), "kind": "incident", "detail": f"e{i}"}, now=t)
        logchain.append(self.log, {"at": iso(T0 - 5000), "kind": "incident", "detail": "tarde", "late": True},
                        now=T0 + 300)
        logchain.append(self.log, {"at": iso(T0 + 400), "kind": "incident", "detail": "e3"}, now=T0 + 400)
        got = [e["detail"] for e in logcursor.recent(self.log, since=iso(T0 + 50))]
        self.assertEqual(got, ["e1", "e2", "e3"])

    def test_readers_no_longer_load_the_whole_log(self):
        """guard, fleet y remote leían el fichero entero (10.000 líneas: 34 ms y ~140 MB de pico)."""
        from arx.modules import fleet, guard
        for i in range(40):
            self.add(f"cosa {i}", now=T0 + i)
        real = os.read
        with mock.patch("pathlib.Path.read_text", side_effect=AssertionError("lectura entera")):
            got = guard._recent_incidents(5)
            self.assertEqual([e["detail"] for e in got], [f"cosa {i}" for i in range(35, 40)])
        self.assertIs(real, os.read)
        self.assertTrue(callable(fleet.sync))


if __name__ == "__main__":
    unittest.main()
