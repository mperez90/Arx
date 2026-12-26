"""0.1.2 · lo que solo escribe el guardián (pkgseal.json, pkgseal-keys.gpg, trusttime.json, maintainers.pinned): antes de
escribirlo le dice al gate la huella de lo que va a escribir, y el gate lo reconoce aunque el anuncio de después le
llegue tarde. Una pasada legítima no da un crítico; lo que reescriba otro proceso, aunque sea root, sí.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import pkgseal, selfprotect  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402

STORE = {"v": 1, "sealed": True, "anchors": {}, "pkgs": {"sl:arm64": {"ver": "5.02-1", "md5": "x"}}}


class _Sealing(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        accounts._forget_gate()
        pkgseal._unsaid[:] = [0.0, 0]
        accounts._UNTAKEN.clear()
        self.addCleanup(accounts._UNTAKEN.clear)
        self.addCleanup(pkgseal._unsaid.__setitem__, slice(None), [0.0, 0])

    def guardian(self):
        return mock.patch.object(config, "in_service", lambda: True)

    def alarms(self):
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        return [e.get("file") for e in self.tampered()]


class ALateAnnouncementIsNotAnAlarm(_Sealing):
    def test_a_pass_whose_announcement_arrives_late(self):
        """El guardián escribe el sello y su anuncio de después llega pasado el plazo (ocupado, o el gate tarda en
        contestarle): con la huella anunciada antes, el gate lo reconoce y no da el crítico."""
        with self.as_guardian(), self.guardian(), mock.patch.object(pkgseal, "_announce", lambda *a, **k: None):
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), [])

    def test_the_same_without_the_announcement_before_was_the_false_alarm(self):
        with self.as_guardian(), self.guardian(), mock.patch.object(pkgseal, "_announce", lambda *a, **k: None), \
                mock.patch.object(pkgseal, "_announce_intent", lambda *a, **k: None):
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_the_pinned_keys_are_not_rewritten_if_they_are_the_same(self):
        src = os.path.join(self.tmp, "trusted.gpg")
        with open(src, "wb") as f:
            f.write(b"llavero binario")
        with self.as_guardian(), self.guardian():
            pkgseal._keep_keys([src])
            p = config.state_dir() / "pkgseal-keys.gpg"
            before = os.stat(p)
            pkgseal._keep_keys([src])
            after = os.stat(p)
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual(self.alarms(), [])


class EveryServiceFileIsSaidBefore(_Sealing):
    """La huella previa de los cuatro ficheros (también trusttime.json, maintainers.pinned y las llaves), y que con ella
    el anuncio de después puede perderse sin crítico."""

    def lose_after(self):
        return mock.patch.object(accounts, "announce", lambda *a, **k: None)   # el anuncio de después, perdido

    def test_trusttime(self):
        from arx.modules import trusttime
        trusttime._mem.update(t=None, path=None, logged=None)
        self.addCleanup(trusttime._mem.update, t=None, path=None, logged=None)
        with self.as_guardian(), self.guardian(), self.lose_after(), \
                mock.patch("arx.modules.response.record", lambda e: None):
            self.assertTrue(trusttime.observe(time.time() - 60, "InRelease prueba"))
        self.assertTrue((config.state_dir() / "trusttime.json").exists())
        self.assertEqual(self.alarms(), [])

    def test_maintainers(self):
        from arx import relsig
        relsig._unsaid_copy.update(text=None, prev=None)
        with self.as_guardian(), self.guardian(), self.lose_after():
            relsig._write_copy("sk-ssh-ed25519@openssh.com AAAA m\n")
        self.assertTrue(relsig._pinned_path().exists())
        self.assertEqual(self.alarms(), [])

    def test_the_keys(self):
        src = os.path.join(self.tmp, "trusted.gpg")
        with open(src, "wb") as f:
            f.write(b"otro llavero")
        with self.as_guardian(), self.guardian(), mock.patch.object(pkgseal, "_announce", lambda *a, **k: None):
            pkgseal._keep_keys([src])
        self.assertEqual(self.alarms(), [])


class TheDigestIsUsedOnce(_Sealing):
    def test_spent_when_the_announcement_after_adopts_it(self):
        """Revisión P1: lo normal es que el anuncio de después llegue a tiempo y adopte; la huella previa ya no vale y
        volver a ese contenido más tarde, de mano de otro, avisa."""
        first, second = dict(STORE), dict(STORE, budget=1)
        with self.as_guardian(), self.guardian():
            pkgseal._save(first)
            pkgseal._save(second)
        self.assertEqual(self.alarms(), [])
        self.assertEqual(self.k.expect.get("pkgseal"), {})
        config.write_json(config.state_dir() / "pkgseal.json", first)   # otro vuelve al contenido anterior
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_spent_when_the_watcher_adopts_it(self):
        with self.as_guardian(), self.guardian(), mock.patch.object(pkgseal, "_announce", lambda *a, **k: None):
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), [])
        self.assertEqual(self.k.expect.get("pkgseal"), {})


class NotWrittenUntilTheGateTakesIt(_Sealing):
    """Revisión P2: con un gate que manda y que no toma la huella (el guardián recién arrancado, sin respuesta), el
    fichero no se escribe: queda para la pasada siguiente. Nunca hay un fichero vigilado escrito sin que el gate lo sepa."""

    def test_a_gate_that_does_not_recognize_the_guardian_yet(self):
        sleeps = []
        with self.guardian(), mock.patch.object(accounts.time, "sleep", sleeps.append):   # aún no lo reconoce
            self.assertFalse(pkgseal._save(dict(STORE)))
        self.assertEqual(sleeps, list(accounts.ANNOUNCE_RETRY_S))                        # con los reintentos
        self.assertFalse((config.state_dir() / "pkgseal.json").exists())
        with mock.patch.object(pkgseal, "_backend", lambda: "dpkg"):                  # la pasada vuelve pronto
            self.assertTrue(pkgseal.due(now=pkgseal.time.monotonic() + pkgseal.RETRY_UNSAID_S + 1))
        pkgseal._unsaid[0] = 0.0
        self.assertEqual(self.alarms(), [])
        with self.as_guardian(), self.guardian():                                        # ya lo reconoce
            self.assertTrue(pkgseal._save(dict(STORE)))
        self.assertEqual(self.alarms(), [])

    def test_a_gate_that_ruled_and_does_not_answer(self):
        with self.as_guardian(), self.guardian(), mock.patch.object(accounts, "gate_rules", lambda: False), \
                mock.patch.object(accounts, "governs_mark", lambda: True), \
                mock.patch.dict(accounts._GATE, {"seen": False}):
            self.assertEqual(accounts.announce_intent("pkgseal", "0" * 64), "wait")

    def test_without_a_gate_that_rules_it_is_written_as_always(self):
        with self.guardian(), mock.patch.object(accounts, "gate_rules", lambda: False), \
                mock.patch.object(accounts, "governs_mark", lambda: False), \
                mock.patch.dict(accounts._GATE, {"seen": False}):
            self.assertEqual(accounts.announce_intent("pkgseal", "0" * 64), "none")

    def test_the_keys_already_there_are_said_again(self):
        """Revisión P5: si el fichero ya tiene esos bytes no se reescribe, pero se vuelve a decir (pone al día la foto
        del gate tras un anuncio perdido)."""
        src = os.path.join(self.tmp, "trusted.gpg")
        with open(src, "wb") as f:
            f.write(b"llavero")
        said = []
        with self.as_guardian(), self.guardian():
            pkgseal._keep_keys([src])
            with mock.patch.object(pkgseal, "_announce", lambda key, digest=None: said.append(key)):
                pkgseal._keep_keys([src])
        self.assertEqual(said, ["pkgseal-keys"])


class NotWrittenUntilTakenEitherForTimeOrTheLog(_Sealing):
    """Revisión P2 (lo que faltaba probar): trusttime.json tampoco se escribe hasta que el gate toma su huella, y el
    sello no se apunta en el registro sin ella (el registro nombraría una raíz que el disco no tiene)."""

    def refused(self):
        return mock.patch.object(accounts, "_announce_intent", lambda file, sha256: "wait")

    def test_trusttime_waits_for_the_gate(self):
        from arx.modules import trusttime
        trusttime._mem.update(t=None, path=None, logged=None)
        trusttime._unsaid["data"] = None
        self.addCleanup(trusttime._mem.update, t=None, path=None, logged=None)
        self.addCleanup(trusttime._unsaid.__setitem__, "data", None)
        ts = time.time() - 60
        with self.as_guardian(), self.guardian(), self.refused(), \
                mock.patch("arx.modules.response.record", lambda e: None):
            trusttime.observe(ts, "InRelease prueba")
        self.assertFalse((config.state_dir() / "trusttime.json").exists())   # no se escribe
        self.assertIsNotNone(trusttime._unsaid["data"])                        # queda pendiente
        with self.as_guardian(), self.guardian(), mock.patch("arx.modules.response.record", lambda e: None):
            trusttime.observe(ts, "InRelease prueba")                           # el gate ya la toma
        self.assertTrue((config.state_dir() / "trusttime.json").exists())
        self.assertIsNone(trusttime._unsaid["data"])
        self.assertEqual(self.alarms(), [])

    def test_the_seal_is_not_logged_without_the_gate(self):
        import _pgptest
        from test_0112_lim_confianza_manifiestos import Repo, SSHD, make_deb
        r = Repo(self, _pgptest.Key(b"\x07" * 32))
        deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        r.publish(deb, "openssh-server", "1:9.2p1-2", "amd64")
        r.install(deb, "openssh-server", "1:9.2p1-2", "amd64")
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        logged = []
        with mock.patch("arx.modules.response.record", lambda e, **k: logged.append(e.get("kind"))):
            with self.refused():
                res = r.update()
            self.assertTrue(res.get("unsaid"))
            self.assertNotIn("pkg_manifest_sealed", logged)                              # ni registro
            self.assertFalse((config.state_dir() / "pkgseal.json").exists())             # ni fichero
            self.assertFalse((config.state_dir() / "pkgseal-keys.gpg").exists())         # ni copia de las llaves
            r.update()
        self.assertIn("pkg_manifest_sealed", logged)
        self.assertTrue((config.state_dir() / "pkgseal.json").exists())


class APendingCopyOnlyExcusesThePreviousOne(_Sealing):
    """Revisión S3: con la copia nueva de maintainers.pinned pendiente, en disco solo vale la anterior conocida; otra
    copia distinta sigue siendo manipulación."""

    def setUp(self):
        super().setUp()
        from arx import relsig
        self.relsig = relsig
        relsig._unsaid_copy.update(text=None, prev=None)
        self.addCleanup(relsig._unsaid_copy.update, text=None, prev=None)

    def pending(self, old, new):
        """En disco la copia `old`; el registro ya dice `new`, que el gate aún no tomó."""
        self.relsig._pinned_path().write_text(old)
        with self.as_guardian(), self.guardian(), \
                mock.patch.object(accounts, "_announce_intent", lambda file, sha256: "wait"):
            self.relsig._write_copy(new)
        self.assertEqual(self.relsig._unsaid_copy, {"text": new, "prev": old})

    def state(self, new):
        with mock.patch.object(self.relsig, "_logged_pin", lambda: {"text": new}), \
                mock.patch.object(self.relsig, "_read_text", lambda p: (
                    self.relsig._pinned_path().read_text() if str(p) == str(self.relsig._pinned_path()) else new)), \
                mock.patch.object(self.relsig, "_write_copy", lambda text: None):
            return self.relsig.pinned(record=False)["state"]

    def test_the_previous_copy_is_not_tampering(self):
        self.pending("sk-ssh-ed25519@openssh.com AAAA vieja\n", "sk-ssh-ed25519@openssh.com BBBB nueva\n")
        self.assertNotEqual(self.state("sk-ssh-ed25519@openssh.com BBBB nueva\n"), "tampered")

    def test_another_copy_is(self):
        self.pending("sk-ssh-ed25519@openssh.com AAAA vieja\n", "sk-ssh-ed25519@openssh.com BBBB nueva\n")
        self.relsig._pinned_path().write_text("sk-ssh-ed25519@openssh.com CCCC de otro\n")
        self.assertEqual(self.state("sk-ssh-ed25519@openssh.com BBBB nueva\n"), "tampered")


class WhatTheGateDoesNotTakeIsSaid(_Sealing):
    """Revisión S2: si el gate sigue sin tomar la huella, la pasada vuelve cada vez más tarde (una primera pasada son
    minutos de trabajo), y pasado un rato un hallazgo propio lo dice."""

    def refused(self):
        return mock.patch.object(accounts, "_announce_intent", lambda file, sha256: "wait")

    def test_each_time_later(self):
        waits = []
        with self.refused():
            for _ in range(8):
                before = pkgseal.time.monotonic()
                self.assertFalse(pkgseal._may_write("pkgseal", "0" * 64))
                waits.append(round(pkgseal._unsaid[0] - before, -1))
        self.assertEqual(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600])
        with mock.patch.object(accounts, "_announce_intent", lambda file, sha256: "ok"):
            self.assertTrue(pkgseal._may_write("pkgseal", "0" * 64))
        self.assertEqual(pkgseal._unsaid[1], 0)                           # tomada: de vuelta a 60 s

    def clock(self):
        now = [1000.0]
        p = mock.patch.object(accounts, "_untaken_clock", lambda: now[0])
        p.start()
        self.addCleanup(p.stop)
        return now

    def test_after_a_while_a_finding_says_so(self):
        """Sigue negándose pasado el plazo: el alto, con los ficheros."""
        now = self.clock()
        with self.refused():
            self.assertEqual(accounts.announce_intent("trusttime", "0" * 64), "wait")
            self.assertEqual(accounts.announce_intent("pkgseal", "0" * 64), "wait")
            now[0] += 60
            self.assertEqual(accounts.untaken_findings(), [])                # un rato, todavía no
            now[0] += accounts.UNTAKEN_ALARM_S
            accounts.announce_intent("pkgseal", "0" * 64)                    # su pasada lo vuelve a pedir
            accounts.announce_intent("trusttime", "0" * 64)
            found = accounts.untaken_findings()
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_writes_untaken", "high")])
        self.assertIn("pkgseal, trusttime", found[0]["detail"])
        with mock.patch.object(accounts, "_announce_intent", lambda file, sha256: "ok"):
            accounts.announce_intent("pkgseal", "0" * 64)
            accounts.announce_intent("trusttime", "0" * 64)
        self.assertEqual(accounts.untaken_findings(), [])

    def test_a_single_refusal_is_asked_again_before_saying_anything(self):
        """Revisión T1: el gate no contestó una vez (se reiniciaba) y trusttime.json no se vuelve a pedir hasta la
        siguiente hora firmada: antes de avisar, el barrido lo pide otra vez; ahora lo toma, se escribe y no hay aviso."""
        from arx.modules import trusttime
        trusttime._mem.update(t=None, path=None, logged=None)
        trusttime._unsaid["data"] = None
        self.addCleanup(trusttime._mem.update, t=None, path=None, logged=None)
        self.addCleanup(trusttime._unsaid.__setitem__, "data", None)
        now = self.clock()
        with self.as_guardian(), self.guardian(), self.refused(), \
                mock.patch("arx.modules.response.record", lambda e: None):
            trusttime.observe(time.time() - 60, "InRelease prueba")
        self.assertIn("trusttime", accounts._UNTAKEN)
        now[0] += accounts.UNTAKEN_ALARM_S + 1
        with self.as_guardian(), self.guardian():                           # el gate ya contesta
            self.assertEqual(accounts.untaken_findings(), [])
        self.assertNotIn("trusttime", accounts._UNTAKEN)
        self.assertTrue((config.state_dir() / "trusttime.json").exists())

    def test_asked_again_and_still_refused_is_said(self):
        from arx.modules import trusttime
        trusttime._unsaid["data"] = {"t": 1}
        self.addCleanup(trusttime._unsaid.__setitem__, "data", None)
        now = self.clock()
        with self.guardian(), self.refused():
            accounts.announce_intent("trusttime", "0" * 64)
            now[0] += accounts.UNTAKEN_ALARM_S + 1
            found = accounts.untaken_findings()                              # lo vuelve a pedir: sigue sin tomarla
        self.assertEqual([f["kind"] for f in found], ["self_writes_untaken"])

    def test_nothing_left_to_write_is_forgotten(self):
        now = self.clock()
        with self.refused():
            accounts.announce_intent("maintainers", "0" * 64)
        now[0] += accounts.UNTAKEN_ALARM_S + 1
        self.assertEqual(accounts.untaken_findings(), [])                    # ni copia pendiente ni aviso
        self.assertNotIn("maintainers", accounts._UNTAKEN)

    def test_the_sweep_says_it(self):
        """El aviso llega al barrido del guardián (keep_dropin), no solo a quien lo pregunte."""
        said = {"kind": "self_writes_untaken", "sev": "high", "detail": "x"}
        with mock.patch.object(accounts, "untaken_findings", lambda now=None: [said]), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: None), \
                mock.patch.object(selfprotect, "self_identity_findings", lambda env=None: []), \
                mock.patch.object(selfprotect, "_keep_dropin", lambda cfg, *a, **k: []):
            self.assertIn(said, selfprotect.keep_dropin({}))


class SomeoneElseIsStillCritical(_Sealing):
    def test_root_rewriting_the_seal_after_a_pass(self):
        with self.as_guardian(), self.guardian():
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), [])
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "sealed": true, "pkgs": {}}')
        self.assertEqual(self.alarms(), ["pkgseal"])
        text = selfprotect.findings(list(self.k.events))[-1]["detail"]
        self.assertIn("no fue el guardián de Arx, el único que lo escribe", text)

    def test_another_content_while_the_guardian_announced_one(self):
        """Root escribe otra cosa justo cuando el guardián anunció la suya: la huella no casa."""
        digest = hashlib.sha256(config.serialized(STORE)).hexdigest()
        with self.as_guardian(), self.guardian():
            self.assertEqual(accounts.announce_intent("pkgseal", digest), "ok")
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "root": "otra"}')
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_only_the_guardian_announces_what_it_will_write(self):
        rogue = b'{"v": 1, "root": "de otro"}'
        digest = hashlib.sha256(rogue).hexdigest()
        with self.guardian():   # otra orden (no el guardián), aunque diga que es el servicio
            self.assertEqual(self.ask({"op": "wrote", "file": "pkgseal", "intent": True, "sha256": digest}),
                             {"ok": False, "why": "grant"})
        (config.state_dir() / "pkgseal.json").write_bytes(rogue)
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_an_announcement_is_used_once_and_expires(self):
        digest = hashlib.sha256(config.serialized(STORE)).hexdigest()
        with self.as_guardian(), self.guardian():
            accounts.announce_intent("pkgseal", digest)
        with mock.patch.object(selfprotect.time, "monotonic", return_value=selfprotect.time.monotonic()
                               + selfprotect.EXPECT_S + 1):
            config.write_json(config.state_dir() / "pkgseal.json", STORE)   # mucho después, con la misma huella
            self.assertEqual(self.alarms(), ["pkgseal"])

    def test_at_most_eight_digests_and_only_digests(self):
        with self.as_guardian(), self.guardian():
            for i in range(selfprotect.EXPECT_MAX + 1):
                self.assertEqual(self.ask({"op": "wrote", "file": "pkgseal", "intent": True,
                                           "sha256": f"{i:064x}"}), {"ok": True})
            self.assertEqual(self.ask({"op": "wrote", "file": "pkgseal", "intent": True, "sha256": "no-hex"}),
                             {"ok": False, "why": "file"})
        kept = self.k.expect["pkgseal"]
        self.assertEqual(len(kept), selfprotect.EXPECT_MAX)
        self.assertNotIn(f"{0:064x}", kept)                    # se va la más antigua

    def test_only_from_the_service(self):
        """Fuera del servicio (una orden de arx) no se anuncia nada antes: ni se pregunta al gate."""
        asked = []
        with mock.patch.object(accounts, "_ask_gate", lambda req, timeout=0: asked.append(req)):
            self.assertEqual(accounts.announce_intent("pkgseal", "0" * 64), "none")
        self.assertEqual(asked, [])

    def test_not_for_files_that_need_an_account(self):
        with self.as_guardian(), self.guardian():
            r = self.ask({"op": "wrote", "file": "mode", "intent": True, "sha256": "0" * 64})
        self.assertEqual(r, {"ok": False, "why": "file"})


class TheGraceIsNotTheWallClock(_Sealing):
    def test_a_wall_clock_jump_does_not_turn_a_pending_change_into_an_alarm(self):
        """El plazo del anuncio cuenta con el reloj monotónico: un salto de la hora de pared entre dos repasos (la
        primera sincronización tras arrancar) no da el crítico antes de tiempo; pasado el plazo de verdad, sí."""
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "root": "otra"}')
        self.k.watch_files()
        with mock.patch.object(selfprotect.time, "time", return_value=time.time() + 3600):
            self.k.watch_files()
        self.assertEqual(self.tampered(), [])
        self.k.watch_files(time.monotonic() + selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual([e.get("file") for e in self.tampered()], ["pkgseal"])


class TheGateIsKnownBeforeConnecting(unittest.TestCase):
    """P4: quién es el gate se resuelve ANTES de conectar; el gate solo espera la petición unos segundos desde que acepta,
    y una comprobación lenta por systemd ya no la deja fuera de plazo."""

    def test_asked_before_connecting(self):
        import shutil
        import socket
        import tempfile
        order = []
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        sock = os.path.join(d, "gate.sock")
        open(sock, "w").close()

        class _Sock:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, t):
                pass

            def connect(self, path):
                order.append("connect")

        with mock.patch.object(selfprotect, "_main_pid", lambda unit: order.append("who") or 4242), \
                mock.patch.object(selfprotect, "_peer_pid", lambda s: 4242), \
                mock.patch.object(selfprotect, "_conn_verified", lambda *a, **k: True), \
                mock.patch.object(selfprotect, "exchange", lambda s, req, limit: order.append("send") or {"ok": True}), \
                mock.patch.object(socket, "socket", _Sock):
            self.assertEqual(selfprotect.ask_gate({"op": "status"}, path=sock), {"ok": True})
        self.assertEqual(order, ["who", "connect", "send"])

    def test_without_its_socket_systemd_is_not_asked(self):
        asked = []
        with mock.patch.object(selfprotect, "_main_pid", lambda unit: asked.append(unit)):
            self.assertIsNone(selfprotect.ask_gate({"op": "status"}, path="/nonexistent/arx-gate.sock"))
        self.assertEqual(asked, [])


class TheGateKnowsTheGuardianFromItsFirstWord(unittest.TestCase):
    """El guardián recién arrancado: si el gate aún no lo reconoce (su foto de systemd es de antes, o lo dio por «sin
    resolver» hace un momento), relee lo de systemd en el acto antes de rechazarlo. Solo para quien puede serlo."""

    def setUp(self):
        p = mock.patch.dict(selfprotect._fresh, {"at": float("-inf"), "busy": False})   # el tope, de cero
        p.start()
        self.addCleanup(p.stop)

    def gate_cache(self):
        cache = {"on": True, "data": {}, "at": {"arx.service": 1.0}}
        woke = []

        def soon():
            woke.append(1)
            cache["at"]["arx.service"] = cache["at"]["arx.service"] + 1.0
        return cache, woke, soon

    def test_a_new_guardian_is_recognized_at_its_first_announcement(self):
        cache, woke, soon = self.gate_cache()
        seen = iter([False, True])
        selfprotect._unresolved["arx.service"] = time.monotonic()
        self.addCleanup(selfprotect._unresolved.pop, "arx.service", None)
        with mock.patch.object(selfprotect, "is_service", lambda pid: next(seen)), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 12345)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit, *a, **k: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", soon):
            self.assertTrue(selfprotect.is_service_now(4242))
        self.assertEqual(woke, [1])
        self.assertNotIn("arx.service", selfprotect._unresolved)

    def test_it_is_asked_again_when_the_last_answer_is_from_before_it_started(self):
        for where in ("/arx.slice/arx.service", "/system.slice/arx.service"):
            cache, woke, soon = self.gate_cache()
            cache["data"]["arx.service"] = {"ActiveState": "inactive", "ControlGroup": ""}
            selfprotect._fresh["at"] = float("-inf")
            with self.subTest(where), mock.patch.object(selfprotect, "is_service", lambda pid: bool(woke)), \
                    mock.patch.object(selfprotect, "_stat", lambda pid: (1, 12345)), \
                    mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: where), \
                    mock.patch.object(selfprotect, "_unit_cache", cache), \
                    mock.patch.object(selfprotect, "refresh_soon", soon):
                self.assertTrue(selfprotect.is_service_now(4242))
                self.assertEqual(woke, [1])

    def test_someone_else_is_not_worth_asking_systemd(self):
        cache, woke, soon = self.gate_cache()
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (777, 12345)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit, *a, **k: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", soon):
            self.assertFalse(selfprotect.is_service_now(4242))
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 12345)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/user.slice/session-1.scope"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit, *a, **k: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", soon):
            self.assertFalse(selfprotect.is_service_now(4242))
        self.assertEqual(woke, [])

    def test_the_announcement_uses_it_before_the_state_lock(self):
        """S1: la espera va antes del cerrojo del estado (lo necesita el repaso que contesta al núcleo)."""
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._grant = lambda grant, pid: None
        k.state_lock = threading.RLock()
        k.accts = {}
        known, held = [False], []

        def free():                               # desde otro hilo (el cerrojo es reentrante)
            got = []
            t = threading.Thread(target=lambda: got.append(
                k.state_lock.acquire(blocking=False) and (k.state_lock.release() or True)))
            t.start()
            t.join(2)
            return got[0]

        def now(pid):
            held.append(free())
            known[0] = True                       # relee lo de systemd: desde ahora lo reconoce
            return True
        sent = []
        conn = types.SimpleNamespace(sendall=sent.append)
        with mock.patch.object(selfprotect, "is_service", lambda pid: known[0]), \
                mock.patch.object(selfprotect, "is_service_now", now):
            k._answer(conn, {"op": "wrote", "file": "pkgseal", "intent": True, "sha256": "0" * 64}, 4242)
        self.assertEqual(held, [True])            # el cerrojo, libre mientras relee
        self.assertEqual(json.loads(sent[0]), {"ok": True})

    def test_many_requests_do_not_hold_up_the_sweep(self):
        """S1: 32 peticiones seguidas de un proceso que cumple las dos condiciones (las pone root) no retienen el
        cerrojo del estado, y solo la primera espera: un refresco por esta vía cada segundo como mucho."""
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._grant = lambda grant, pid: None
        k.state_lock = threading.RLock()
        k.accts = {}
        cache = {"on": True, "data": {}, "at": {"arx.service": 1.0}}   # nadie la refresca: cada espera, la entera
        sent = []
        conn = types.SimpleNamespace(sendall=sent.append)
        worst, stop = [0.0], threading.Event()

        def sweep():
            while not stop.is_set():
                t = time.monotonic()
                with k.state_lock:
                    worst[0] = max(worst[0], time.monotonic() - t)
                time.sleep(0.01)
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 12345)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit, *a, **k: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", lambda: None):
            t = threading.Thread(target=sweep, daemon=True)
            t.start()
            began = time.monotonic()
            for _ in range(32):
                k._answer(conn, {"op": "wrote", "file": "pkgseal", "intent": True, "sha256": "0" * 64}, 4242)
            took = time.monotonic() - began
            stop.set()
            t.join(2)
        self.assertEqual({json.loads(x)["why"] for x in sent}, {"grant"})
        self.assertLess(took, selfprotect.FRESH_WAIT_S + 0.5)      # una espera, no 32
        self.assertLess(worst[0], 0.2)                               # el repaso nunca esperó detrás


class AFirstPassCutShortLeavesNoTrace(unittest.TestCase):
    """La primera pasada de pkgseal cortada antes de sellar (el guardián reiniciado al poner la autoprotección, o una
    actualización): la copia de las llaves se escribe después del sello, así que el guardián siguiente empieza de cero
    sin dar el sello por manipulado."""

    def setUp(self):
        import _pgptest
        from test_0112_lim_confianza_manifiestos import Repo, SSHD, make_deb
        self.r = Repo(self, _pgptest.Key(b"\x07" * 32))
        deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        self.r.publish(deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.install(deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.restart()

    def restart(self):
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        pkgseal._mem.update(sig=None, store=None)

    def test_cut_before_the_seal(self):
        with mock.patch.object(pkgseal, "_accepted", side_effect=RuntimeError("cortada")):
            with self.assertRaises(RuntimeError):
                self.r.update()
        self.assertFalse((config.state_dir() / "pkgseal-keys.gpg").exists())
        self.restart()
        self.assertEqual(pkgseal.bound(), "fresh")
        self.r.update()
        self.assertNotIn("pkg_seal_tampered", self.r.kinds())
        self.assertEqual(pkgseal.bound(), "ok")
        self.assertTrue((config.state_dir() / "pkgseal-keys.gpg").exists())

    def test_keys_without_a_seal_are_still_tampering(self):
        """Lo que sigue siendo manipulación: la copia de las llaves sin sello (el sello borrado del registro)."""
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"llavero")
        self.assertEqual(pkgseal.bound(), "tampered")


if __name__ == "__main__":
    unittest.main()
