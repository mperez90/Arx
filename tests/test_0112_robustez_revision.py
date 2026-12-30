"""0.1.2 · robustez · lo que encontraron las dos revisiones independientes de la pista (R# registro/estado,
G# guardián/sensores). Cada prueba reproduce el fallo que describe la revisión.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import time  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _fulldisk import FullDisk  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import logchain, logcursor, response  # noqa: E402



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
        self.d = d
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.state = os.environ["ARX_STATE_DIR"]
        self.log = response._incidents_path()
        logchain._queue.clear()
        logchain._qindex.clear()
        logchain._queue_dropped[0] = 0
        logchain._rot_backoff.update(fails=0, until=0.0)
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
        config._unwritable_paths.clear()
        config._overlay.clear()
        config.degrade_when_unwritable(False)
        self.addCleanup(config.degrade_when_unwritable, False)
        self.addCleanup(logchain._queue.clear)
        self.addCleanup(logchain._qindex.clear)


# ── bloque 1 · R1: lo que protege nunca degrada en silencio ──────────────────
class StrictByDefault(Base):
    def test_r1_telegram_does_not_answer_a_message_whose_offset_it_could_not_save(self):
        """Revisión R1 (poc11): con el disco lleno el offset «antes de actuar» no se guardaba; la ronda siguiente
        recibía el mismo mensaje y se volvía a atender: 5 rondas, 5 veces la misma orden."""
        from arx.modules import telegram
        config.degrade_when_unwritable(True)   # el servicio
        config.save_secrets({"telegram_bot_token": "123:abc"})
        cfg = {"notify": {"telegram_chat_id": "42"}}
        telegram._save({"offset": 0})
        answered = []

        def post(url, payload, timeout=15):
            if url.endswith("/getUpdates"):
                return {"result": [{"update_id": 7, "message": {"chat": {"id": 42, "type": "private"}, "text": "/status"}}]}
            answered.append(payload)
            return {"ok": True}
        with mock.patch.object(telegram, "handle_text", side_effect=lambda *a, **k: answered.append("orden") or "ok"):
            with FullDisk(self.state, free=0):
                for _ in range(5):
                    with self.assertRaises(OSError):
                        telegram.poll_once(cfg, post=post, timeout=0)
            self.assertEqual(answered, [])                          # nada atendido sin apuntarlo antes
            self.assertEqual(telegram.poll_once(cfg, post=post, timeout=0), 1)   # con sitio, una vez
        self.assertEqual(telegram._load()["offset"], 8)

    def test_r1_the_telegram_loop_waits_longer_each_time(self):
        from arx.modules import telegram
        sleeps = []

        class Stop(Exception):
            pass

        def sleep(s):
            sleeps.append(s)
            if len(sleeps) >= 6:
                raise Stop
        with mock.patch.object(telegram, "poll_once", side_effect=OSError(28, "lleno")), \
                mock.patch.object(telegram.time, "sleep", sleep):
            with self.assertRaises(Stop):
                telegram.loop({})
        self.assertEqual(sleeps, [15, 30, 60, 120, 240, 300])

    def test_an_unclassified_write_raises_in_the_service_too(self):
        config.degrade_when_unwritable(True)
        with FullDisk(self.state, free=0):
            with self.assertRaises(OSError):
                config.write_json(config.state_dir() / "upgrade_permit.json", {"used": True})

    def test_the_classified_soft_calls_are_the_documented_ones(self):
        """Toda llamada `soft=True` está en la tabla de las notas (las demás, estrictas). Una nueva obliga a pensarla."""
        import ast
        import glob
        src = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
        soft = set()
        for path in glob.glob(os.path.join(src, "**", "*.py"), recursive=True):
            tree = ast.parse(open(path, encoding="utf-8").read())
            for fn in ast.walk(tree):
                if not isinstance(fn, ast.FunctionDef):
                    continue
                for c in ast.walk(fn):
                    # write: la de una entrada del registro de estado (arx.statefile, 05-B R2b), que es write_json
                    if isinstance(c, ast.Call) and getattr(c.func, "attr", "") in ("write_json", "write") \
                            and any(k.arg == "soft" for k in c.keywords):
                        rel = os.path.relpath(path, src)
                        if rel.startswith(os.path.join("modules", "response") + os.sep):
                            rel = "modules/response.py"   # 05-B R4: el paquete response cuenta como el módulo de antes
                        soft.add(f"{rel}:{fn.name}")
        self.assertEqual(soft, SOFT_CALLS)


T0 = 1_780_000_000.0


class LogBase(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.multiple(logchain, ROTATE_BYTES=1500, ROTATE_MIN_BYTES=600, ROTATE_KEEP=12)
        p.start()
        self.addCleanup(p.stop)
        logchain._early_removals.clear()

    def add(self, detail, now):
        return logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": detail}, now=now)

    def rows(self, f=None):
        return [json.loads(x) for x in open(f or self.log, "rb").read().splitlines()]

    def anchor(self):
        a = logchain.anchor()
        return a["id"], a["ep"], bytes.fromhex(a["key"])


# ── bloque 2 · R3/R4/R12: verificación y retención ───────────────────────────
class Retention(LogBase):
    def test_r3_an_anchor_still_verifies_after_a_normal_retention(self):
        """Revisión R3 (poc2): tras borrar la retención el fichero de la época del ancla, cada línea salía como
        «esta línea se falsificó». Los pasos de la llave van sellados en `log_rotated` y el ancla sigue valiendo."""
        self.add("a", T0)
        anchor = self.anchor()
        with mock.patch.object(logchain, "ROTATE_KEEP", 3):
            for i in range(60):
                self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))    # la llave avanza cada hora, con cabezas distintas
        # tres, y uno más si la propia línea de la retención llenó el fichero
        self.assertIn(len(logchain.rotated_files(self.log)), (3, 4))
        rep = logchain.verify(self.log, anchor_key=anchor, history=True)
        self.assertTrue(rep["ok"], rep["problems"][:3])
        self.assertTrue(rep["anchored"])
        self.assertEqual(rep["mac_ok"], rep["sealed"])

    @mock.patch.object(logchain, "KD2", False)   # cadena v1 (pasos de llave): lo de antes de R3
    def test_rn1_an_anchor_that_cannot_be_applied_is_not_ok_and_never_forged(self):
        """Verificación R-N1: sin sus pasos de llave el ancla no se puede aplicar; antes salía ✓ con salida 0. Ahora
        ok=False con el motivo, y nunca «esta línea se falsificó»."""
        self.add("a", T0)
        anchor = self.anchor()
        with mock.patch.object(logchain, "ROTATE_KEEP", 3), mock.patch.object(logchain, "_key_steps_of",
                                                                             return_value=[]):
            for i in range(60):
                self.add(f"cosa {i:03d}", T0 + 1200 * (i + 1))
        rep = logchain.verify(self.log, anchor_key=anchor, history=True)
        self.assertFalse(rep["ok"])
        self.assertIn("el ancla no se pudo aplicar", rep["anchor_note"])
        self.assertFalse(rep["anchored"])
        self.assertFalse([p for p in rep["problems"] if "falsific" in p["what"]])
        self.assertEqual(rep["missing"]["from"], 0)

    def test_r4_removing_the_oldest_files_is_seen_by_verify_and_by_the_minute_check(self):
        """Revisión R4 (poc1): borrar los apartados más viejos, o todos, no lo notaba nadie en el servidor."""
        for i in range(30):
            self.add(f"cosa {i:03d}", T0 + i)
        rotated = logchain.rotated_files(self.log)
        self.assertGreaterEqual(len(rotated), 3)
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])
        for p in rotated[:2]:
            os.unlink(p)
        rep = logchain.verify(self.log, history=True)
        self.assertFalse(rep["ok"])
        self.assertTrue(any("nunca borró" in p["what"] for p in rep["problems"]), rep["problems"])
        logchain.tick(now=T0 + 100, path=self.log)
        said = [r for r in self.rows() if r.get("kind") == "log_tamper"]
        self.assertEqual(len(said), 2)
        logchain.tick(now=T0 + 160, path=self.log)
        self.assertEqual(len([r for r in self.rows() if r.get("kind") == "log_tamper"]), 2)   # una vez

    def test_r4_the_retention_writes_its_sealed_record_before_deleting_and_never_without_it(self):
        with mock.patch.object(logchain, "ROTATE_KEEP", 2):
            for i in range(20):
                self.add(f"cosa {i:03d}", T0 + i)
            before = logchain.rotated_files(self.log)
            real = logchain.append

            def no_room(path, entry, now=None):
                if (entry or {}).get("kind") == "log_rotated":
                    raise OSError(28, "No space left on device")
                return real(path, entry, now)
            with mock.patch.object(logchain, "append", no_room):
                self.assertEqual(logchain._trim_rotated(self.log), [])   # sin registro sellado, no se borra
            self.assertEqual(logchain.rotated_files(self.log), before)
        rep = logchain.verify(self.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"][:2])
        removed = [n for f in [*logchain.rotated_files(self.log), self.log] for r in self.rows(f)
                   if r.get("kind") == "log_rotated" for n in r["removed"]]
        self.assertTrue(removed)

    def test_r4_removing_a_young_file_is_a_medium_warning(self):
        from arx.modules import vitals
        vitals.reset()
        self.addCleanup(vitals.reset)
        with mock.patch.object(logchain, "ROTATE_KEEP", 2):
            for i in range(20):
                self.add(f"cosa {i:03d}", time.time() + i)
        early = [r for f in [*logchain.rotated_files(self.log), self.log] for r in self.rows(f)
                 if r.get("kind") == "log_rotated" and r.get("early")]
        self.assertTrue(early)
        self.assertEqual(early[0]["sev"], "med")
        vitals.check_state()
        got = vitals.take_findings()
        self.assertEqual({f["kind"] for f in got}, {"log_flooded"})
        self.assertEqual(got[0]["sev"], "med")


# ── bloque 3 · R5: el orden de los apartados es el de la cadena ──────────────
class Order(LogBase):
    def test_r5_a_clock_that_goes_back_does_not_reorder_the_files_nor_lose_cursor_lines(self):
        """Revisión R5 (poc3): el nombre salía del reloj; con el reloj hacia atrás, el apartado nuevo se ordenaba antes
        y el cursor se lo saltaba (12 líneas perdidas en silencio)."""
        self.add("a", T0)
        cur = {"offset": 0, "seq": None, "id": None, "ino": os.stat(self.log).st_ino, "tail": None}
        for i in range(12):
            self.add(f"t1 {i:03d}", T0 + 10 + i)
        for i in range(12):
            self.add(f"t2 {i:03d}", T0 - 86400 + i)              # NTP, una VM restaurada
        names = [p.name for p in logchain.rotated_files(self.log)]
        self.assertEqual(names, sorted(names, key=lambda n: int(n.split("-")[1])))   # el contador manda, no la fecha
        seen = []
        for _ in range(200):
            c = logcursor.revalidate(cur, self.log)
            lines, new_off, last_seq, _w = logcursor.read_batch(c.get("path") or self.log, c["offset"], 4)
            if not lines:
                if c.get("path"):
                    cur = {**cur, "offset": new_off, "ino": c["ino"]}
                    continue
                break
            seen += [json.loads(x)["detail"] for x in lines]
            cur = {"offset": new_off, "seq": last_seq, "id": c.get("id"), "ino": c["ino"],
                   "tail": logcursor.tail_hash(lines[-1].encode())}
        self.assertEqual(seen, ["a"] + [f"t1 {i:03d}" for i in range(12)] + [f"t2 {i:03d}" for i in range(12)])
        self.assertTrue(logchain.verify(self.log, history=True)["ok"])

    def test_r5_the_order_comes_from_the_chain_even_with_a_misleading_name(self):
        for i in range(30):
            self.add(f"cosa {i:03d}", T0 + i)
        files = logchain.rotated_files(self.log)
        self.assertGreaterEqual(len(files), 3)
        # alguien (o una versión vieja) dejó un nombre que ordenaría mal: la cadena sigue mandando
        odd = files[-1].with_name("incidents-000000-20991231.jsonl")
        os.rename(files[-1], odd)
        nxt = logchain._first_cont(self.log)
        self.assertEqual(nxt["file"], files[-1].name)     # el actual sigue diciendo el nombre de antes
        os.rename(odd, files[-1])
        self.assertEqual([p.name for p in logchain.rotated_files(self.log)], [p.name for p in files])

    def test_r5_trim_removes_the_oldest_by_the_chain(self):
        with mock.patch.object(logchain, "ROTATE_KEEP", 2):
            for i in range(12):
                self.add(f"t1 {i:03d}", T0 + i)
            for i in range(20):
                self.add(f"t2 {i:03d}", T0 - 86400 + i)
        rep = logchain.verify(self.log, history=True)
        self.assertTrue(rep["ok"], rep["problems"][:2])
        kept = {r["detail"] for f in [*logchain.rotated_files(self.log), self.log] for r in self.rows(f)
                if r.get("kind") == "incident"}
        self.assertIn("t2 019", kept)                              # lo último nunca se borra
        self.assertNotIn("t1 000", kept)                           # lo más viejo, sí


# ── bloque 6 · R9: cursores en todos los ficheros ────────────────────────────
class Cursors(LogBase):
    def test_r9_a_witness_asking_for_a_line_in_a_set_aside_file_gets_it_and_its_file(self):
        for i in range(14):
            self.add(f"cosa {i:03d}", T0 + i)
        head = logchain.head()["id"]
        where, off, exact, lost = logcursor.locate_any(self.log, head, 3)
        self.assertNotEqual(where, self.log)
        self.assertEqual((exact, lost), (True, 0))
        lines = logcursor.read_batch(where, off)[0]
        self.assertEqual(json.loads(lines[0])["logchain"]["seq"], 4)

    def test_r9_an_exporter_whose_file_was_removed_goes_on_and_says_how_much_it_lost(self):
        self.add("a", T0)
        cur = logcursor.end_position(self.log)
        with mock.patch.object(logchain, "ROTATE_KEEP", 1):
            for i in range(30):
                self.add(f"cosa {i:03d}", T0 + i + 1)
        c = logcursor.revalidate(cur, self.log)
        self.assertGreater(c.get("gap", 0), 0)
        oldest = logchain.rotated_files(self.log)[0]
        self.assertEqual(c.get("path"), str(oldest))               # el siguiente que queda, no el actual
        first = json.loads(logcursor.read_batch(c["path"], c["offset"])[0][0])
        self.assertEqual(first["logchain"]["seq"], cur["seq"] + c["gap"] + 1)


# ── bloque 7 · R10/R12: cerrojos y rotación ──────────────────────────────────
class LocksAndRotation(LogBase):
    def test_r12_verify_while_the_log_rotates(self):
        """Revisión R12: verify listaba y abría fuera del cerrojo; una rotación a la vez daba «no es el fichero que dejó
        Arx» falsos. Ahora abre por descriptor dentro del cerrojo."""
        for i in range(10):
            self.add(f"cosa {i:03d}", T0 + i)
        real = logchain._lines_of_fd
        done = []

        def rotate_meanwhile(fd, limit=None):
            if not done:
                done.append(1)
                with mock.patch.object(logchain, "ROTATE_BYTES", 1):
                    self.add("durante", T0 + 50)                     # rota mientras verify lee
            yield from real(fd, limit)
        with mock.patch.object(logchain, "_lines_of_fd", rotate_meanwhile):
            rep = logchain.verify(self.log, history=True)
        self.assertTrue(done)
        self.assertTrue(rep["ok"], rep["problems"][:3])

    @unittest.skipUnless(os.path.exists("/proc/locks"), "necesita /proc/locks (Linux)")
    def test_r10_a_stopped_holder_costs_its_full_wait_once(self):
        """Revisión R10: con un `arx` parado (Ctrl+Z) con el cerrojo, cada llamada esperaba el plazo entero."""
        import signal
        import subprocess
        src = os.path.join(os.path.dirname(__file__), "..", "src")
        code = ("import sys, time; sys.path.insert(0, %r); from arx import config\n"
                "with config.locked():\n    print('ok', flush=True); time.sleep(60)\n") % src
        proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, env=os.environ)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        self.assertEqual(proc.stdout.readline().strip(), "ok")
        os.kill(proc.pid, signal.SIGSTOP)
        t = time.monotonic()
        with self.assertRaises(config.LockTimeout):
            with config.locked(timeout=1.5):
                pass
        self.assertGreaterEqual(time.monotonic() - t, 1.4)
        t = time.monotonic()
        with self.assertRaises(config.LockTimeout):
            with config.locked(timeout=1.5):
                pass
        self.assertLess(time.monotonic() - t, 1.0)                  # el mismo parado: casi sin esperar
        os.kill(proc.pid, signal.SIGCONT)
        self.assertFalse(config._still_stopped("state"))           # ya no está parado: se espera otra vez
        proc.kill()
        proc.wait()
        with config.locked(timeout=5):
            pass

    def test_r12_a_rotation_that_always_fails_waits_between_attempts(self):
        for i in range(5):
            self.add(f"cosa {i:03d}", T0 + i)
        shas = []
        real = logchain._sha_of
        with mock.patch.object(os, "link", side_effect=PermissionError(1, "no")), \
                mock.patch.object(logchain, "_sha_of", lambda fd, n: shas.append(n) or real(fd, n)), \
                mock.patch.object(logchain, "ROTATE_BYTES", 100):
            for i in range(20):
                self.add(f"más {i:03d}", T0 + 10 + i)
        self.assertEqual(len(shas), 1)                              # un intento, no veinte SHA-256 de 32 MiB
        self.assertGreater(logchain._rot_backoff["until"], time.monotonic())


# ── bloque 4 · R6/G2: recuperar un fichero dañado sin retroceder ─────────────
class Corruption(Base):
    def setUp(self):
        super().setUp()
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        from arx.modules import vitals
        self.vitals = vitals
        vitals.reset()
        self.addCleanup(vitals.reset)
        config.take_corrupt_events()
        config.take_corrupt_markers()

    def test_r6_accounts_json_is_never_restored_on_its_own(self):
        """Revisión R6 (poc9a): un accounts.json dañado volvía al .bak y revivía una cuenta recién borrada («mallory»)."""
        from arx import accounts
        p = config.config_dir() / "accounts.json"
        config.write_json(p, {"accounts": {"ana": {"role": "superadmin"}, "mallory": {"role": "admin"}}})
        config.write_json(p, {"accounts": {"ana": {"role": "superadmin"}}})      # se quita a mallory
        config.save_config({"accounts_since": "2026-12-01T00:00:00Z"})
        p.write_bytes(b'{"accounts": {"ana"')                                     # se daña
        self.assertEqual(accounts.load()["accounts"], {})
        self.assertTrue(accounts.lost())                                          # falla cerrado: nada se autoriza
        self.assertEqual(p.read_bytes(), b'{"accounts": {"ana"')                  # U1: se queda donde está
        self.vitals.check_state()
        got = self.vitals.take_findings()
        self.assertEqual([(f["kind"], f["sev"]) for f in got], [("state_corrupt", "crit")])
        self.assertIn("sudo cp", got[0]["detail"])

    def test_g2_config_json_comes_back_without_going_back_to_the_word(self):
        p = config.config_path()
        config.write_json(config.config_dir() / "accounts.json", {"accounts": {"ana": {"role": "superadmin"}}})
        config.save_config({"auth_word": {"algo": "scrypt", "hash": "x"}, "lang": "es"})
        config.save_config({"accounts_since": "2026-12-01T00:00:00Z", "lang": "es"})   # se pasa a cuentas
        self.assertFalse(os.path.samefile(p, str(p) + ".bak"))                     # una copia, no un enlace
        os.unlink(str(p) + ".bak")
        # aun con un .bak viejo, con cuentas, la palabra no vuelve
        with open(str(p) + ".bak", "w") as f:
            json.dump({"auth_word": {"algo": "scrypt", "hash": "x"}, "lang": "es"}, f)
        p.write_bytes(b"{roto")
        got = config.load_config()
        self.assertNotIn("auth_word", got)
        self.assertTrue(got.get("accounts_since"))

    def test_g2_after_changing_a_credential_the_bak_is_already_the_new_version(self):
        config.save_config({"auth_word": {"algo": "scrypt", "hash": "viejo"}})
        config.save_config({"accounts_since": "2026-12-01T00:00:00Z"})
        bak = json.loads(open(str(config.config_path()) + ".bak").read())
        self.assertNotIn("auth_word", bak)
        self.assertEqual(bak.get("accounts_since"), "2026-12-01T00:00:00Z")

    def test_r6_what_the_cli_finds_first_still_reaches_the_guard(self):
        """Revisión R6 (poc9b): si el primero en leer el fichero dañado era `sudo arx status`, la restauración se hacía
        en silencio y el guardián no veía nada."""
        import subprocess
        f = config.state_dir() / "findings.json"
        config.write_json(f, {"a": 1})
        config.write_json(f, {"a": 2})
        f.write_bytes(b"{roto")
        src = os.path.join(os.path.dirname(__file__), "..", "src")
        code = ("import sys; sys.path.insert(0, %r); from arx import config; "
                "print(config.read_json(config.state_dir() / 'findings.json', {}))") % src
        out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=os.environ, timeout=60)
        self.assertIn("'a': 1", out.stdout)                                        # la CLI volvió a la copia
        self.assertEqual(config.take_corrupt_events(), [])                         # este proceso no lo vio
        self.vitals.check_state()
        got = self.vitals.take_findings()
        self.assertEqual([f["kind"] for f in got], ["state_corrupt"])
        self.vitals.check_state()
        self.assertEqual(self.vitals.take_findings(), [])                          # una vez

    def test_a_corrupt_copy_nobody_reported_is_found_by_the_guard(self):
        (config.state_dir() / "baseline.json.corrupt-20261214T000000Z").write_bytes(b"x")
        self.vitals.check_state()
        self.assertEqual([f["kind"] for f in self.vitals.take_findings()], ["state_corrupt"])


# ── bloque 8 · R11/G4/G8: avisos con histéresis ──────────────────────────────
class Hysteresis(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import guard, vitals
        self.g, self.v = guard, vitals
        vitals.reset()
        self.addCleanup(vitals.reset)

    def test_g4_a_detector_failing_3_of_4_sweeps_alerts_once(self):
        """Revisión G4 (flap.py): un detector que falla 3 de cada 4 barridos daba 10 avisos altos en 20 minutos."""
        state = {"i": 0}

        def flaky():
            state["i"] += 1
            if state["i"] % 4:
                raise ValueError("a veces")
            return []
        alerts = 0
        for _ in range(40):                                    # 40 vueltas (20 min a 30 s)
            self.v.cycle_begin()
            self.g._quietly(flaky, [])
            self.v.cycle_end()
            alerts += len([f for f in self.v.take_findings() if f["kind"] == "detector_failed"])
        self.assertEqual(alerts, 1)

    def test_g8_failures_count_per_sweep_not_per_call(self):
        """Revisión G8: un envoltorio por elemento (uno por hallazgo) avisaba en cada barrido con 3 elementos rotos, o
        nunca si se mezclaban con buenos."""
        def per_item(x):
            if x == "malo":
                raise ValueError(x)
            return x
        import functools
        for sweep in range(2):
            self.v.cycle_begin()
            for x in ("bueno", "malo", "bueno", "malo", "malo"):
                self.g._quietly(functools.partial(per_item, x), None)
            self.v.cycle_end()
            self.assertEqual(self.v.take_findings(), [])         # dos barridos fallidos: aún no
        self.v.cycle_begin()
        self.g._quietly(functools.partial(per_item, "malo"), None)
        self.v.cycle_end()
        self.assertEqual([f["kind"] for f in self.v.take_findings()], ["detector_failed"])   # al tercer barrido

    def test_r11_small_writes_that_fit_do_not_end_a_disk_full_episode(self):
        """Revisión R11 (poc12): con el disco casi lleno, una escritura pequeña que cabía borraba el «disco lleno»;
        salía un disk_full alto cada dos barridos (o ninguno)."""
        config.degrade_when_unwritable(True)
        big = config.state_dir() / "baseline.json"
        small = config.state_dir() / "watch.json"
        alerts = []
        for sweep in range(10):
            with FullDisk(self.state, free=0):
                config.write_json(big, {"x": sweep}, soft=True)          # la grande no cabe
            config.write_json(small, {"y": sweep}, soft=True)            # la pequeña sí
            self.v.check_disk(self.state)
            alerts += [f["kind"] for f in self.v.take_findings()]
        self.assertEqual(alerts, ["disk_full"])
        self.assertEqual([r["kind"] for r in self.v.take_records()], [])     # sigue lleno para la grande
        config.write_json(big, {"x": "ya cabe"}, soft=True)
        t = time.time()
        self.v.check_disk(self.state, now=t)
        self.assertEqual([r["kind"] for r in self.v.take_records()], [])   # G-N4: unos minutos sin nada pendiente
        self.v.check_disk(self.state, now=t + self.v.DISK_CLOSE_S)
        self.assertEqual([r["kind"] for r in self.v.take_records()], ["disk_recovered"])

    def test_r11_episodes_close_together_are_one(self):
        config.degrade_when_unwritable(True)
        f = config.state_dir() / "a.json"
        for _ in range(3):
            with FullDisk(self.state, free=0):
                config.write_json(f, {"x": 1}, soft=True)
            self.v.check_disk(self.state)
            config.write_json(f, {"x": 2}, soft=True)
            self.v.check_disk(self.state)
        self.assertEqual([x["kind"] for x in self.v.take_findings()], ["disk_full"])

    def test_gn4_with_little_room_but_everything_written_it_ends_after_a_few_minutes(self):
        """Antes (R11) con 300 MB libres no acababa nunca aunque todo se escribiera bien (verificación G-N4: con 400 MB
        durante 2 h seguía «lleno» y doctor daba ✗ para siempre). Ahora acaba tras DISK_CLOSE_S sin nada pendiente; el
        poco sitio lo dice disk_low."""
        config.degrade_when_unwritable(True)
        f = config.state_dir() / "a.json"
        with FullDisk(self.state, free=0):
            config.write_json(f, {"x": 1}, soft=True)
        t = time.time()
        self.v.check_disk(self.state, now=t)
        config.write_json(f, {"x": 2}, soft=True)

        class Tight:
            f_bavail, f_frsize, f_blocks, f_favail, f_files = (300 << 20) // 4096, 4096, 10 ** 7, 10 ** 6, 10 ** 6
        with mock.patch.object(self.v.os, "statvfs", return_value=Tight()):
            self.v.check_disk(self.state, now=t + 30)
            self.assertEqual(self.v.take_records(), [])                  # aún no: unos minutos sin nada pendiente
            self.assertTrue(self.v.disk_status()["full"])
            self.v.check_disk(self.state, now=t + 30 + self.v.DISK_CLOSE_S)
        self.assertEqual([r["kind"] for r in self.v.take_records()], ["disk_recovered"])
        self.assertFalse(self.v.disk_status()["full"])


# ── bloque 10 · G3: copytruncate .gz sin cargarlo en memoria ────────────────
class GzipCopy(Base):
    def _log(self, mb):
        from arx.modules import sensors
        log = os.path.join(self.d, "auth.log")
        line = b"Dec 14 05:00:00 host sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 5 ssh2\n"
        with open(log, "wb") as f:
            blk = line * 10000
            for _ in range(mb * 1024 * 1024 // len(blk)):
                f.write(blk)
        sensors._tail_new(log, "authtest")
        return sensors, log, line

    def test_g3_a_compressed_copy_is_checked_without_loading_it(self):
        """Revisión G3 (gz_mem.py): con un auth.log de 300 MB y su copia .gz, la memoria residente pasaba de 31 a
        359 MB (MemoryMax=512M). Aquí, con 24 MB, lo que reserva Python no pasa de 8 MB (tope fijo, no crece)."""
        import gzip
        import tracemalloc
        sensors, log, line = self._log(24)
        with open(log, "rb") as src, gzip.open(log + ".1.gz", "wb", compresslevel=1) as dst:
            shutil.copyfileobj(src, dst)
        os.truncate(log, 0)
        with open(log, "ab") as f:
            f.write(line)
        tracemalloc.start()
        try:
            lines, tampered = sensors._tail_new(log, "authtest")
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertFalse(tampered)
        self.assertEqual(len(lines), 1)
        self.assertLess(peak, 8 << 20)                              # antes: todo lo descomprimido (24 MB)

    def test_g3_copies_older_than_the_last_read_are_not_opened(self):
        import gzip
        sensors, log, line = self._log(1)
        old = log + "-20261101.gz"
        with gzip.open(old, "wb") as g:
            g.write(b"viejo\n")
        past = time.time() - 3 * 86400
        os.utime(old, (past, past))
        opened = []
        real = gzip.open
        with mock.patch.object(gzip, "open", lambda p, *a, **k: opened.append(p) or real(p, *a, **k)):
            os.truncate(log, 0)
            self.assertTrue(sensors._tail_new(log, "authtest")[1])        # sin copia buena: sigue siendo vaciarlo
        self.assertNotIn(old, opened)


# ── bloque 11 · G5/G6/G7 y el bucle completo del autor ───────────────────────
class GuardLoop(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import guard, sensors
        self.g, self.s = guard, sensors
        guard._deferred.clear()
        guard._wake_last.clear()
        guard._sweep_costs.clear()
        guard._author_waited.clear()
        with guard._woken_lock:
            guard._woken.clear()
        self.addCleanup(guard._deferred.clear)
        self.addCleanup(guard._sweep_costs.clear)

    def test_the_author_loop_end_to_end(self):
        """Revisión (hueco de pruebas): hallazgo aplazado por su autor → despertar «author» → barrido completo → sale con
        su autor."""
        path = os.path.join(self.d, "99-hook")
        with open(path, "w") as f:
            f.write("x")
        writers = []

        def finding():
            return {"kind": "integrity", "sev": "crit", "detail": f"{path}: cambiado", "fp_key": f"integrity|{path}",
                    "target": {"file": "apt", "path": path}}
        watch = dict(self.s._audit_watch)
        self.addCleanup(self.s._audit_watch.update, watch)
        self.s._audit_watch.update(seen=True, disabled=False)
        with mock.patch.object(self.s, "poll_writers", lambda: None), \
                mock.patch.object(self.s, "authors_of", lambda p, since=None: list(writers)), \
                mock.patch.object(self.s, "AUDIT_YOUNG_S", 0.1), mock.patch.object(self.g, "MIN_GAP_S", 0.0), \
                mock.patch.object(self.g.burst, "next_deadline", return_value=None), \
                mock.patch.object(self.g.events, "check", lambda h: (True, [])), \
                mock.patch.object(self.g.burst, "due", return_value=False):
            first = finding()
            self.g._await_authors([first], {})                       # barrido 1: sin autor todavía
            self.assertTrue(first.get("postponed"))
            self.assertEqual(self.g._ready([dict(first)]), [])         # no se decide en este barrido
            t = time.monotonic()
            woken = self.g._wait(30, t)                                 # se adelanta a su hora, no al intervalo
            self.assertEqual(woken, ["author"])
            self.assertLess(time.monotonic() - t, 5)
            self.assertTrue(self.g._needs_full(woken, time.monotonic()))   # completo: la integridad vuelve a mirarse
            writers.append({"at": time.time(), "exe": "/usr/bin/apt", "pid": 7, "uid": 0})
            second = finding()
            self.g._await_authors([second], {})                        # barrido 2: ya con autor
            self.assertFalse(second.get("postponed"))
            self.assertEqual(second["by"][-1]["exe"], "/usr/bin/apt")
            self.assertEqual(len(self.g._ready([dict(second)])), 1)

    def test_g5_the_long_pause_is_only_for_degradable_wakes(self):
        """Revisión G5: con el presupuesto gastado, lo urgente (ransomware, audit, el autor) esperaba 10 s. (Desde
        G-N2 la pausa se espera con _wake, no con time.sleep: se mide el tiempo, con las pausas a escala.)"""
        self.g._note_sweep_cost(self.g.WAKE_CPU_BUDGET_S + 1, ["port"])
        with mock.patch.object(self.g, "MIN_GAP_S", 0.1), mock.patch.object(self.g, "MIN_GAP_BUSY_S", 0.6), \
                mock.patch.object(self.g.burst, "next_deadline", return_value=None):
            self.g._wakeup("ransomware")
            t0 = time.monotonic()
            self.g._wait(30, t0)
            self.assertLess(time.monotonic() - t0, 0.4)
            self.g._wakeup("port")
            t0 = time.monotonic()
            self.g._wait(30, t0)
            self.assertGreaterEqual(time.monotonic() - t0, 0.55)     # solo adelantos degradables: la pausa larga

    def test_g6_restarting_the_follower_drops_what_the_old_one_queued(self):
        """Revisión G6: el seguidor relanzado volvía a leer desde el cursor del disco lo que aún estaba en la cola:
        líneas dobles y una fuerza bruta que contaba el doble."""
        import threading
        self.s._follow.update(lock=self.s._follow.get("lock") or threading.Lock(),
                              lines=[{"MESSAGE": "Failed password for root from 203.0.113.9 port 1 ssh2"}],
                              cursor="s=viejo", lost=0)
        with mock.patch.object(self.s, "follow_start", return_value=True), \
                mock.patch.object(self.s, "follow_stop", lambda: None):
            self.assertTrue(self.s.follow_restart())
        self.assertEqual((self.s._follow["lines"], self.s._follow["cursor"]), ([], None))

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "necesita /proc (Linux)")
    def test_g7_an_owner_born_mid_sweep_is_found(self):
        """Revisión G7: la foto de procesos se toma al empezar el barrido; un dueño nacido después no se veía hasta el
        barrido siguiente."""
        import subprocess
        from arx.modules import proctable, recon, sweepcache
        sweepcache.begin_sweep()
        try:
            proctable.pids()                                           # la foto
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            self.addCleanup(child.wait)
            self.addCleanup(child.kill)
            self.assertIn(child.pid, proctable.new_pids())
            self.assertNotIn(child.pid, proctable.pids())
            got = recon._owners_among([child.pid], {"no-existe"})
            self.assertEqual(got, {})
        finally:
            sweepcache.end_sweep()


SOFT_CALLS = {
    # qué intentos de parar el vigía de DNS se avisaron ya; sin disco sigue en memoria y tras un reinicio se repite el aviso
    "modules/dnsearly.py:_remember",
    # lo que contestó el TPM sobre su certificado; sin disco se le vuelve a preguntar
    "modules/tpmchip.py:update",
    # lo contado del libro de accesos; sin disco sigue en memoria, y lo encontrado se avisa igual
    "modules/accessbook.py:_save",
    # lo que se junta de una instalación de paquete; sin disco sigue en memoria y, tras un arranque, se avisa por separado
    "modules/pkgaccounts.py:_save", "modules/pkgstory.py:absorb", "modules/pkgstory.py:keep", "modules/pkgstory.py:told",
    # lo que se sabe de cada web (raíces de aplicación, libro de rutas, páginas); sin disco sigue en memoria y se reintenta
    "modules/webapps.py:note", "modules/webbook.py:flush", "modules/webpages.py:_save",
    # las ventanas de accesos fallidos y quién trabajaba ya con cada servicio; sin disco siguen en el barrido siguiente
    "modules/authlogs.py:scan", "modules/authwatch.py:sweep",
    # los reinicios por memoria; sin disco solo se pierde el espaciado entre reinicios
    "modules/vitals.py:memory_restart_done",
    # revisión A6: las credenciales de privwatch al parar; sin disco, el arranque siguiente hace su foto como antes
    "modules/privwatch.py:save_exit",
    # lo que esperaba en memoria al quitarse las cuentas; sin disco sigue en memoria y se reintenta en el barrido siguiente
    "stateseal.py:_write_plain_staged",
    # la tabla del cortafuegos: con qué puertos y con qué texto quedó entera; sin disco se compara como tras un arranque
    "modules/tablestate.py:pinned", "modules/tablestate.py:_remember",
    # las opciones de cgroup2 de este arranque (en /run); sin sitio, la base es la que ve el guardián al arrancar
    "modules/selfprotect.py:_cg2_write",
    # y en qué arranque se apuntaron; sin disco, lo dice su llave (_cg2_due)
    "modules/selfprotect.py:_cg2_note",
    # los mínimos del núcleo que se repusieron, para contarlos; sin disco se reponen igual
    "modules/sysctls.py:keep", "modules/sysctls.py:_told",
    # 0.1.2 · lim-red (L2-8, L2-2): memorias de red guardadas para el reinicio; sin disco se pierden como antes
    "modules/response.py:save_net_memory", "modules/netnew.py:save_memory", "modules/dnstunnel.py:save_long",
    "modules/response.py:_save_findings", "modules/response.py:flush_seen", "modules/response.py:_save_blocks",
    "modules/response.py:_strike", "modules/response.py:_net_offender", "modules/response.py:_note_action",
    # Z1: las direcciones de un freno de /64 levantado a mano; sin disco, alguna podría volver a ponerlo como antes
    "modules/response.py:note_lifted64",
    "modules/response.py:remind_decisions", "modules/response.py:_never_block_ips",
    "modules/response.py:note_own_write", "modules/response.py:_save_pending",
    "modules/guard.py:_spend_budget", "modules/guard.py:persist_watch_status", "modules/guard.py:_ai_notices",
    "modules/guard.py:_ai_health_notices", "modules/guard.py:_daily_report", "modules/guard.py:_say_mode",
    "modules/guard.py:_start_learning",
    "modules/sensors.py:_tail_new", "modules/sensors.py:_writers_save", "modules/sensors.py:_win_write",
    "modules/sensors.py:_log_vanished", "modules/sensors.py:_audit_save",
    "modules/intel.py:_failed", "modules/intel.py:_ok", "modules/intel.py:check", "modules/intel.py:report",
    "modules/intel.py:_unmark",
    # 0.1.3: los avisos que esperan al token del bot. Sin sitio, el proceso que los tiene los envía desde su memoria
    "notify.py:keep_waiting", "notify.py:_waiting_sent",
    "modules/authsvc.py:scan", "modules/burst.py:_save", "modules/canaries.py:_save", "modules/crowdsec.py:_persist",
    "modules/exfil.py:sweep", "modules/filewatch.py:_gate_events", "modules/filewatch.py:events_done",
    "modules/gate.py:read_events", "modules/gate.py:events_done", "modules/metrics.py:count_verdicts",
    "modules/pkgtx.py:save_deferred", "modules/pkgtx.py:note_rpm_ops", "modules/profile.py:_save",
    "modules/ransomware.py:flush_touched", "modules/rootcheck.py:_kcore_mark", "modules/selfprofile.py:_run",
    "modules/tamper.py:journald_storage", "modules/trust.py:assess", "modules/trust.py:note_concerns",
    "modules/webroots.py:scan",
    # 0.1.2 · las firmas que ya se conocían en cada script; sin disco, sigue lo de memoria
    "modules/webroots.py:_signed_save",
    "modules/witness.py:_update_target", "modules/witness.py:beat_once",
    "notify.py:defer_findings", "notify.py:_record_results", "notify.py:take_deferred",
    "telemetry.py:due", "telemetry.py:send", "export/prom.py:deliver", "export/runner.py:update_state",
    "modules/baseline.py:_maturation_hwm", "modules/baseline.py:auto_start",
    # 0.1.2 · límites (L4-3): la medida de una regla de vacuna sobre el host es una caché (se vuelve a medir si falta)
    "modules/vaccines.py:_note_bench",
    # 0.1.2 · quién intentó leer lo que solo lee el gate; sin disco va a la capa de /run, y si se pierde el aviso se repite
    "modules/secretreads.py:_note",
    "modules/vaccines.py:_quarantine",   # revisión L4 (A3): con el disco lleno vale en memoria; nunca «limpio» por error
    # 0.1.2 · estado (04-M7): reanclar los plazos del freno y de la reincidencia a su tiempo observado (los mismos
    # ficheros que ya eran soft en _note_action y _strike) y el propio tiempo observado (obstime: lo perdido se rehace
    # desde lo último guardado, a favor de plazos más largos)
    "modules/response.py:_reanchor_actions", "modules/response.py:_reanchor_strikes",
    "obstime.py:_state", "obstime.py:observe", "obstime.py:save_now",
    # 0.1.2 · flakes5 (revisión de L2): lo visto del DNS, sus tramos vigilados y cuándo se abrió cada conexión,
    # para el reinicio de Arx (sin disco, sigue lo de memoria)
    "modules/dnstunnel.py:persist", "modules/flowwatch.py:_persist_openings",
    # 0.1.2 · egreso: el cuaderno de la salida, memoria de lo ya visto (sin disco, sigue en memoria y se escribe después)
    "modules/egressbook.py:save",
    # 0.1.2 · refactors (05-B R2): el registro del estado pasa el soft de quien llama, y la nota de versiones es soft
    # (sin disco, sigue en memoria; perderla solo hace volver a pasar por migraciones idempotentes)
    "statefile.py:write", "statefile.py:_record",
    # 0.1.2 · lo ya visto en los directorios de Python; sin disco vale lo de memoria y, si se pierde, se vuelve a juzgar
    "modules/pymods.py:look",
    # 0.1.3 (F2): el estado del colector del registro de acciones (cursores, la última vista de los ficheros, el índice
    # por cuenta y lo recogido que aún no cupo en el registro): con el disco lleno sigue en memoria y se escribe al
    # volver el sitio; perderlo en un corte con el disco lleno solo hace releer desde lo último guardado
    "modules/actionlog.py:_save_state",
    "modules/riskbook.py:_save",
    # 0.1.3 (F2): lo que escribió Arx, para no atribuírselo a nadie; sin disco sigue en memoria y nunca detiene el paso
    "modules/actionlog.py:note_arx",
    # 0.1.3: las direcciones físicas vistas de la pasarela y del DHCP; perder lo último solo hace volver a contarlo
    "modules/localnet.py:sweep",
}


class LosFicherosAbiertosSeCierran(unittest.TestCase):
    """En src/arx, lo que abre open() u os.fdopen() y se lee o se escribe en el sitio va dentro de un with."""

    def test_no_open_is_used_without_with(self):
        def opens(n):
            if not isinstance(n, ast.Call):
                return False
            f = n.func
            if isinstance(f, ast.Name):
                return f.id == "open"
            return (isinstance(f, ast.Attribute) and f.attr == "fdopen"
                    and isinstance(f.value, ast.Name) and f.value.id == "os")

        top = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "arx")
        found = []
        for folder, _dirs, files in os.walk(top):
            for name in sorted(files):
                if not name.endswith(".py"):
                    continue
                path = os.path.join(folder, name)
                with open(path, encoding="utf-8", newline="\n") as f:
                    tree = ast.parse(f.read())
                for n in ast.walk(tree):
                    used = None
                    if isinstance(n, ast.Attribute) and n.attr in ("read", "readline", "readlines", "write"):
                        used = n.value
                    elif isinstance(n, (ast.For, ast.comprehension)):
                        used = n.iter
                    if used is not None and opens(used):
                        found.append(f"{os.path.relpath(path, top)}:{used.lineno}")
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
