"""0.1.2 · lo que solo escribe el guardián (pkgseal.json, pkgseal-keys.gpg, trusttime.json, maintainers.pinned): antes de
escribirlo le dice al gate la huella de lo que va a escribir, y el gate lo reconoce aunque el anuncio de después le
llegue tarde. Una pasada legítima no da un crítico; lo que reescriba otro proceso, aunque sea root, sí.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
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
        relsig._unsaid_copy["text"] = None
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
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", soon):
            self.assertTrue(selfprotect.is_service_now(4242))
        self.assertEqual(woke, [1])
        self.assertNotIn("arx.service", selfprotect._unresolved)

    def test_someone_else_is_not_worth_asking_systemd(self):
        cache, woke, soon = self.gate_cache()
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (777, 12345)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", soon):
            self.assertFalse(selfprotect.is_service_now(4242))
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 12345)), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/user.slice/session-1.scope"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_unit_cache", cache), \
                mock.patch.object(selfprotect, "refresh_soon", soon):
            self.assertFalse(selfprotect.is_service_now(4242))
        self.assertEqual(woke, [])

    def test_the_announcement_uses_it(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._grant = lambda grant, pid: None
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "is_service_now", lambda pid: True):
            r = k._wrote({"file": "pkgseal", "intent": True, "sha256": "0" * 64}, 4242)
        self.assertEqual(r, {"ok": True})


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
