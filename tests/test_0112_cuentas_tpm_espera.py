"""0.1.2 · el gate que arranca con el TPM sin contestar («unavailable»): del disco toma solo lo que no afloja, el aviso
es alto y el vigilante espera a que se compruebe; comprobado el estado, lo del disco se mira frente a lo sellado.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, tpmseal as T  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402
from _tpm2fake import FakeTPM2, patch_tpm  # noqa: E402


class Counter:
    """El contador de Arx en un TPM de mentira: NV_ReadPublic, NV_DefineSpace, NV_Increment y NV_Read."""

    def __init__(self):
        self.nv: dict[int, int | None] = {}

    def xfer(self, cmd: bytes):
        _tag, _size, cc = struct.unpack(">HII", cmd[:10])
        body = cmd[10:]
        if cc == T.CC_NV_READPUBLIC:
            return (0, b"") if struct.unpack(">I", body[:4])[0] in self.nv else (0x18B, b"")
        if cc == T.CC_NV_DEFINE:
            p = 8 + struct.unpack(">I", body[4:8])[0]
            p += 2 + struct.unpack(">H", body[p:p + 2])[0]
            idx = struct.unpack(">I", body[p + 2:p + 6])[0]
            if idx in self.nv:
                return 0x14C, b""
            self.nv[idx] = None
            return 0, b""
        idx = struct.unpack(">I", body[4:8])[0]
        if idx not in self.nv:
            return 0x18B, b""
        if cc == T.CC_NV_INCREMENT:
            self.nv[idx] = (self.nv[idx] or 0) + 1
            return 0, b""
        if cc == T.CC_NV_READ:
            if self.nv[idx] is None:
                return T.RC_NV_UNINITIALIZED, b""
            return 0, struct.pack(">I", 10) + struct.pack(">H", 8) + struct.pack(">Q", self.nv[idx]) + b"\0" * 5
        return 0x143, b""


class Silent:
    """El transporte del TPM de mentira; con `down`, cada CreatePrimary contesta TPM_RC_RETRY (y se cuentan)."""

    def __init__(self, fake: FakeTPM2):
        self.fake, self.down, self.refused = fake, False, 0

    def __call__(self, _t, cmd: bytes) -> bytes:
        if self.down and struct.unpack(">I", cmd[6:10])[0] == T.CC_CREATE_PRIMARY:
            self.refused += 1
            return struct.pack(">HII", T.TPM_ST_NO_SESSIONS, 10, 0x922)
        return self.fake.raw(cmd)


def _more_tokens() -> dict:
    cfg = config.load_config_disk()
    return {**cfg, "ai": {**(cfg.get("ai") or {}), "daily_tokens": 10 ** 9}}


class _Waiting(_Gate):
    def setUp(self):
        super().setUp()
        tpm = Counter()

        class NV(T.NVCounter):
            def _xfer(self, cmd):
                return tpm.xfer(cmd)
        for p in (mock.patch.object(T, "NVCounter", NV),
                  mock.patch.dict(T._nv, {"counter": None, "why": None, "at": 0.0})):
            p.start()
            self.addCleanup(p.stop)
        self.fake = FakeTPM2()
        self.net = Silent(self.fake)
        patch_tpm(self, self.fake, raw=self.net)

    def _restart_silent(self):
        self.start()
        self.k.close()
        T._keys.clear()
        self.net.down = True
        self.start()
        self.assertEqual(self.k.auth_seal, "unavailable")
        return self.k

    def _back(self):
        self.net.down = False
        T._busy["until"] = 0.0                     # pasado BUSY_TTL_S (la recomprobación llega a los AUTH_RECHECK_S)
        self.k._recheck_auth(now=10 ** 10)

    def _said(self, *actions):
        return [e for e in self.k.events if e["action"] in actions]


class TheGateWaitingForTheTPM(_Waiting):
    def test_once_the_tpm_seals_again_the_state_is_checked_at_the_next_round(self):
        self._restart_silent()
        self.k._recheck_auth()                           # sin contestar: la siguiente, a los AUTH_RECHECK_S
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.net.down = False
        T._busy["until"] = 0.0
        self.assertTrue(self.k._persist_auth())          # el TPM vuelve a sellar
        self.k._recheck_auth()                           # en la vuelta siguiente, sin esperar
        self.assertEqual(self.k.auth_seal, "ok")

    def test_a_permitted_return_counts_the_same_when_the_tpm_answers_later(self):
        self.start()
        self.k._reseal = {"what": "downgrade", "at": time.time(), "program": selfprotect._program_id(),
                          "left": {"what": "downgrade", "to": "0.1.1.1", "by": "mperez"}}
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        T._keys.clear()
        self.net.down = True
        self.start()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.assertEqual(self.k._return_left(), {})              # sin comprobar no cuenta
        self._back()
        self.assertEqual(self.k.auth_seal, "ok")
        self.assertEqual(self.k._return_left().get("to"), "0.1.1.1")
        self.assertEqual(((self.k.sealed.get("returned") or {}).get("left") or {}).get("by"), "mperez")

    def test_meanwhile_the_disk_counts_only_for_what_does_not_loosen(self):
        disk = config.load_config_disk()
        self._restart_silent()
        self.assertEqual(self.k.files["config"], selfprotect.without_loosening(disk))
        self.assertTrue(selfprotect.settings(selfprotect.gate_config())["enabled"])
        self.assertTrue(selfprotect.gate_config()["accounts"]["require_key"])
        self.assertEqual(self._said("self_state_tampered", "self_state_gone"), [])

    def test_the_notice_that_the_tpm_did_not_answer_is_high(self):
        self._restart_silent()
        self.assertEqual(len(self._said("self_state_unchecked")), 1)
        found = selfprotect.findings([{"action": "self_state_unchecked", "at": 0}])
        self.assertEqual([x["sev"] for x in found], ["high"])

    def test_a_tpm_that_did_not_answer_is_not_waited_for_again_in_each_operation(self):
        self.start()
        self.k.close()
        T._keys.clear()
        self.net.down = True
        self.net.refused = 0
        self.start()                                    # gate_config, el estado, los secretos: muchas aperturas
        self.assertEqual(self.k.auth_seal, "unavailable")
        once = self.net.refused
        self.assertGreater(once, 0)
        with self.assertRaises(T.SealUnavailable):
            T.unseal(selfprotect.GATE_SEAL, b"arx-sealed-v2 tpm2\n{}")
        self.assertEqual(self.net.refused, once)        # en BUSY_TTL_S no se le vuelve a preguntar
        T._busy["until"] = 0.0
        self.net.down = False
        self.k._recheck_auth(now=10 ** 10)
        self.assertEqual(self.k.auth_seal, "ok")        # pasado el plazo, sí

    def test_a_thread_can_wait_less_for_the_tpm_than_the_others(self):
        import threading
        with mock.patch.object(T, "RETRY_BUDGET_S", 10.0), mock.patch.dict(T._budget_all, {"s": None}):
            T.set_budget(2.0)
            self.addCleanup(T.set_budget, None)
            got = []
            t = threading.Thread(target=lambda: got.append(T.retry_budget()))
            t.start()
            t.join()
            self.assertEqual((T.retry_budget(), got), (2.0, [10.0]))   # el del bucle del gate, solo en su hilo
            T.set_budget(30.0)
            self.assertEqual(T.retry_budget(), 10.0)                     # nunca más que el de siempre

    def test_meanwhile_what_it_seals_is_what_the_gate_before_left(self):
        self.start()
        self.k.close()
        before = json.loads((config.state_dir() / "gate-auth.json").read_text())
        T._keys.clear()
        self.net.down = True
        self.start()
        sealed = self.k._sealed_memory()
        self.assertEqual(sealed.get("photos"), before.get("photos"))                # no lo provisional de ahora
        self.assertEqual(sealed.get("accounts_photo"), before.get("accounts_photo"))

    def test_a_tpm_that_stays_silent_is_said_in_critical_with_who_has_it_open(self):
        """A1-b: pasados UNCHECKED_CRIT_S, crítico (con quién tiene abierto el TPM), cada hora; lo remoto sigue esperando."""
        from arx.modules import tpmusers
        self._restart_silent()
        t0 = float(self.k.started)
        with mock.patch.object(tpmusers, "holders", lambda skip=None: [{"pid": 77, "comm": "holder", "exe": "x"}]):
            self.k._recheck_auth(now=t0 + 60)
            self.assertEqual(self._said("self_state_still_unchecked"), [])            # aún no
            self.k._recheck_auth(now=t0 + selfprotect.UNCHECKED_CRIT_S + 1)
            self.k._recheck_auth(now=t0 + selfprotect.UNCHECKED_CRIT_S + 120)        # dentro de la hora: no se repite
            self.k._recheck_auth(now=t0 + selfprotect.UNCHECKED_CRIT_S + selfprotect.UNCHECKED_EVERY_S + 2)
        ev = self._said("self_state_still_unchecked")
        self.assertEqual(len(ev), 2)
        found = selfprotect.findings(ev[:1])
        self.assertEqual([x["sev"] for x in found], ["crit"])
        self.assertIn("holder (pid 77)", found[0]["detail"])
        from arx import throttle
        self.assertGreaterEqual(throttle.paused(self.k.auth["prudent"], self.k._seen_now()), throttle.CAP_S - 1)

    def test_the_accounts_meanwhile_are_those_of_the_summary(self):
        """c24: con el estado sin comprobar, las cuentas del disco se miran como sin referencia (frente al resumen)."""
        self.start()
        self.k.close()
        T._keys.clear()
        self.net.down = True
        seen = []
        real = selfprotect.Keeper._accounts_without_reference

        def spy(k):
            seen.append(k.sealed.get("verdict"))
            return real(k)
        with mock.patch.object(selfprotect.Keeper, "_accounts_without_reference", spy):
            self.start()
        self.assertEqual(seen, ["unavailable"])

    def test_every_thread_of_the_gate_waits_less_once_it_runs(self):
        """N1: el plazo corto vale también para los hilos que atienden peticiones."""
        import threading
        with mock.patch.object(T, "RETRY_BUDGET_S", 10.0), mock.patch.dict(T._budget_all, {"s": None}):
            T.set_budget(2.0, everywhere=True)
            got = []
            t = threading.Thread(target=lambda: got.append(T.retry_budget()))
            t.start()
            t.join()
            self.assertEqual(got, [2.0])

    def test_the_watcher_waits_for_the_check_before_telling(self):
        self._restart_silent()
        t0 = time.monotonic()
        for dt in (0, selfprotect.WATCH_GRACE_S + 1, selfprotect.WATCH_GRACE_S * 3):
            self.k.watch_files(now=t0 + dt)
        self.assertEqual(self._said("self_state_tampered"), [])

    def test_what_it_tells_before_the_check_blames_nobody(self):
        """Con el TPM sin contestar, la referencia es lo estricto: lo que difiere se dice como algo por comprobar."""
        config.save_config(_more_tokens())
        self._restart_silent()
        t0 = time.monotonic()
        for dt in (0, selfprotect.START_GRACE_S + 1, selfprotect.START_GRACE_S * 2):
            self.k.watch_files(now=t0 + dt)
        told = self._said("self_state_tampered")
        self.assertEqual([(e["file"], e.get("unchecked")) for e in told], [("config", True)])
        self.assertEqual([f["sev"] for f in selfprotect.findings(told)], ["med"])

    def test_what_loosens_more_since_the_start_is_told_as_always(self):
        self._restart_silent()
        config.save_config(_more_tokens())
        t0 = time.monotonic()
        for dt in (0, selfprotect.START_GRACE_S + 1):
            self.k.watch_files(now=t0 + dt)
        told = self._said("self_state_tampered")
        self.assertEqual([(e["file"], e.get("unchecked")) for e in told], [("config", None)])
        self.assertEqual([f["sev"] for f in selfprotect.findings(told)], ["crit"])

    def test_what_was_told_as_unchecked_is_told_again_if_the_seal_does_not_vouch_for_it(self):
        self.start()
        self.k.close()
        T._keys.clear()
        self.net.down = True
        config.save_config(_more_tokens())
        self.start()
        t0 = time.monotonic()
        for dt in (0, selfprotect.START_GRACE_S + 1):
            self.k.watch_files(now=t0 + dt)
        self.assertEqual([e.get("unchecked") for e in self._said("self_state_tampered")], [True])
        self._back()
        self.assertEqual(self.k.auth_seal, "ok")
        told = self._said("self_state_tampered")
        self.assertEqual([(e["file"], e.get("unchecked")) for e in told[1:]], [("config", None)])
        self.assertEqual([f["sev"] for f in selfprotect.findings(told[1:])], ["crit"])

    def test_once_checked_what_matches_the_seal_comes_back_from_the_disk(self):
        disk = config.load_config_disk()
        self._restart_silent()
        self._back()
        self.assertEqual(self.k.auth_seal, "ok")
        self.assertEqual(self.k.files["config"], disk)
        self.assertEqual(self.k.sealed["verdict"], "ok")
        t0 = time.monotonic()
        for dt in (0, selfprotect.START_GRACE_S + 1):
            self.k.watch_files(now=t0 + dt)
        self.assertEqual(self._said("self_state_tampered"), [])
        self.assertEqual(sorted(self.k.accts["accounts"]), ["ana", "luis", "mperez"])
        self.assertTrue(self.k.cfg_refresh)                                  # lo que hace cumplir, al día ya

    def test_what_an_account_vouched_for_meanwhile_stays(self):
        self._restart_silent()
        vouched = {**json.loads(config.config_path().read_text()), "gate": {"mode": "observe"}}
        config.config_path().write_text(json.dumps(vouched))
        g = {"account": "ana", "perm": "configure", "op": "gate-observe", "full": True}
        with mock.patch.object(self.k, "_grant", lambda token, pid: g):
            self.assertTrue(self.k._wrote({"file": "config", "grant": "t", "content": vouched}, 4242)["ok"])
        self._back()
        self.assertEqual(self.k.files["config"], vouched)
        self.assertEqual(self._said("self_state_tampered"), [])

    def test_what_only_hardens_since_the_seal_is_taken_from_the_disk(self):
        self.start()
        self.k.close()
        p = config.config_path()
        d = json.loads(p.read_text())
        d.setdefault("accounts", {})["require_key"] = True
        p.write_text(json.dumps(d))
        T._keys.clear()
        self.net.down = True
        self.start()
        self._back()
        self.assertEqual(self.k.files["config"], d)
        self.assertEqual(self._said("self_state_tampered"), [])


class _DataKeyTPM:
    """Lo que selfprotect usa del TPM para la llave de datos de los códigos (solo eso: el estado va como siempre)."""
    SealUnavailable = T.SealUnavailable

    def __init__(self):
        self.silent, self.calls = False, []

    @staticmethod
    def sealed_kind(blob):
        return T.sealed_kind(blob)

    def seal(self, name, data):
        return T.HEADER2 + b" tpm2\n" + bytes(reversed(data))

    def unseal(self, name, blob):
        self.calls.append(name)
        if self.silent:
            raise T.SealUnavailable("busy")
        head, _, body = blob.partition(b"\n")
        if head != T.HEADER2 + b" tpm2" or name != selfprotect.TOTP_KEY_NAME:
            raise ValueError("no abre")
        return bytes(reversed(body))


class TheDataKeyOfTheCodes(_Gate):
    """El fichero de los secretos de los códigos va cifrado con una llave de datos que el TPM sella: si el TPM no
    contesta al abrirla al arrancar el gate (sin sesiones libres un momento), se vuelve a pedir y los códigos valen en
    cuanto contesta."""

    def setUp(self):
        self.tpm = _DataKeyTPM()
        p = mock.patch.object(selfprotect, "_tpm", lambda: self.tpm)
        p.start()
        self.addCleanup(p.stop)
        super().setUp()
        selfprotect._PREPARED.pop("totp_key", None)
        self.addCleanup(selfprotect._PREPARED.pop, "totp_key", None)

    def _written(self):
        self.start()
        self.k._sync_totp()
        with self.as_guardian():
            selfprotect.gate_restart_findings(self.ask({"op": "status"}))
        self.assertEqual(json.loads((config.state_dir() / selfprotect.TOTP_FILE).read_text())["v"], 2)
        self.k.close()

    def test_a_key_the_tpm_did_not_answer_at_the_start_is_opened_once_it_answers(self):
        self._written()
        self.tpm.silent = True
        self.start()
        self.assertTrue(self.k.totp_wait)
        self.assertNotIn("mperez", self.k.accts.get("secrets") or {})
        self.k._load_held()
        self.assertTrue(self.k.totp_wait)                                   # sigue sin contestar
        self.tpm.silent = False
        self.k._load_held()
        self.assertFalse(self.k.totp_wait, self.k.totp_wait_why)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_a_key_that_does_not_open_is_not_asked_again(self):
        self._written()
        (config.state_dir() / selfprotect.TOTP_KEY_FILE).write_bytes(T.HEADER2 + b" tpm2\nzz")   # de otro TPM
        self.tpm.calls.clear()
        self.start()
        self.k._load_held()
        self.assertTrue(self.k.totp_wait)
        self.assertEqual(self.tpm.calls, [selfprotect.TOTP_KEY_NAME])

class TheStateKeyCountsOnlyWithItsState(_Waiting):
    """rev-integra3 (U5): la llave del estado nace «sin estrenar» (<name>.tpmkey.new) y pasa a la suya, y a contar como
    rastro, solo con el estado ya escrito. Una primera vez cortada entre las dos escrituras (disco lleno, un corte) es
    otra primera vez, no un estado desaparecido; y quien la vuelva a poner como recién creada no hace una primera vez si
    hay referencia (el contador del TPM, la anotación del registro)."""

    def _paths(self):
        key = T._key_path(selfprotect.GATE_SEAL)
        return key, key.with_name(key.name + ".new"), config.state_dir() / accounts.GATE_STATE

    def test_a_first_start_whose_state_did_not_get_written_is_a_first_time_again(self):
        real = config.write_json

        def full(path, obj, *a, **k):
            if str(path).endswith(accounts.GATE_STATE):
                raise OSError(28, "No space left on device")
            return real(path, obj, *a, **k)
        with mock.patch.object(config, "write_json", full):
            self.start()
        key, new, state = self._paths()
        self.assertEqual((key.exists(), state.exists()), (False, False))       # la llave, aún sin estrenar
        T._keys.clear()
        self.start()                                                           # el siguiente, ya con sitio
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual(self.k.accts["secrets"].get("mperez"), self.secrets["mperez"])
        self.assertEqual(self._said("self_state_gone", "self_state_tampered", "self_secrets_unverified"), [])
        self.assertTrue(key.exists())                                          # y ahora sí, con su estado
        self.assertFalse(new.exists())

    def test_cut_after_the_state_and_before_the_key_is_its_own(self):
        with mock.patch.object(T, "state_key_commit", lambda name: None):     # el corte, justo después del estado
            self.start()
        key, new, state = self._paths()
        self.assertEqual((key.exists(), new.exists(), state.exists()), (False, True, True))
        T._keys.clear()
        self.start()
        self.assertEqual(self.k.auth_seal, "ok")                               # la del estado escrito, la suya
        self.assertEqual((key.exists(), new.exists()), (True, False))

    def test_a_key_put_back_as_new_is_not_a_first_time(self):
        self.start()
        self.k.close()
        key, new, state = self._paths()
        state.unlink()
        os.replace(key, new)                                                   # como si no se hubiera estrenado
        T._keys.clear()
        self.start()
        self.assertNotEqual(self.k.auth_seal, "empty")                          # manda la referencia
        self.assertNotIn(self.k.auth_seal, selfprotect.SEALED_GOOD)

    def test_without_a_tpm_the_same(self):
        with mock.patch.object(T, "available", lambda: False):
            real = config.write_json

            def full(path, obj, *a, **k):
                if str(path).endswith(accounts.GATE_STATE):
                    raise OSError(28, "No space left on device")
                return real(path, obj, *a, **k)
            with mock.patch.object(config, "write_json", full):
                self.start()
            T._keys.clear()
            self.start()
            self.assertEqual(self.k.auth_seal, "empty")
            self.assertEqual(self.k.accts["secrets"].get("mperez"), self.secrets["mperez"])


if __name__ == "__main__":
    import unittest
    unittest.main()
