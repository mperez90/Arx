"""0.1.3: qué arranque es este y quién responde por él (arx.modules.bootclock)."""
import os
import sys
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import bootclock, doctor, extanchor, life, pause, selfprotect, witness  # noqa: E402
from _cuentas_fake import AKEY, KEY, _Gate  # noqa: E402
from _swtpm import WithSwTPM  # noqa: E402


def boot(n=1, reset=10, restart=0, cmd=("ro", "quiet"), pcr7="b:aa", slept=0):
    return {"slept": slept, "boot": f"arranque-{n}", "reset": reset, "restart": restart, "cmd": sorted(cmd), "pcr7": pcr7}


class Words(unittest.TestCase):
    def test_what_changes_in_every_boot_is_left_out(self):
        self.assertEqual(bootclock.words("BOOT_IMAGE=/vmlinuz-6.8.0-50 root=UUID=x ro initrd=\\a.img ro lsm=bpf\n"),
                         ["lsm=bpf", "ro", "root=UUID=x"])

    def test_what_may_be_a_secret_is_kept_as_a_print(self):
        for w in ("luks.passphrase=abracadabra", "api_token=abracadabra", "rd.key=abracadabra"):
            out = bootclock.words(w)
            self.assertNotIn("abracadabra", " ".join(out))
            self.assertNotEqual(out, bootclock.words(w + "2"))

    def test_a_long_line_has_a_top(self):
        out = bootclock.words(" ".join(f"a{i}={'x' * 500}" for i in range(4000)))
        self.assertLessEqual(len(out), bootclock.WORDS)
        self.assertLessEqual(max(map(len, out)), bootclock.WORD)


class Judge(unittest.TestCase):
    def kinds(self, had, now):
        evs, keep = bootclock.judge(had, now)
        return [e["action"] for e in evs], keep

    def test_the_first_time_it_is_only_kept(self):
        self.assertEqual(self.kinds(None, boot()), ([], {**boot(), "step": 1}))

    def test_a_restart_and_a_kexec_are_the_usual(self):
        had = {**boot(), "step": 1}
        self.assertEqual(self.kinds(had, boot(2, 11))[0], [])
        self.assertEqual(self.kinds(had, boot(2, 10))[0], [])
        self.assertEqual(self.kinds(had, boot(2, 3))[0], [])      # otro TPM o uno borrado: lo dice el sello

    def test_a_start_without_arx_is_said_with_how_many(self):
        evs, keep = bootclock.judge({**boot(), "step": 1}, boot(2, 14))
        self.assertEqual([(e["action"], e["times"]) for e in evs], [("self_boots_unseen", 3)])
        self.assertEqual(self.kinds(keep, boot(3, 15))[0], [])

    def test_a_tpm_lent_by_a_program_is_said_once(self):
        now = {"boot": boot()["boot"], "slept": 0, "soft": True}
        kinds, keep = self.kinds(None, now)
        self.assertEqual((kinds, bootclock.clean(keep)["soft"]), (["self_tpm_program"], True))
        self.assertEqual(self.kinds(keep, {**now, "boot": "b2"})[0], [])
        self.assertEqual(self.kinds({**boot(), "step": 1}, now)[0], ["self_tpm_program"])
        kinds, keep = self.kinds(keep, boot(2, 11))                # el de verdad, otra vez
        self.assertEqual((kinds, "soft" in keep), ([], False))
        self.assertEqual(self.kinds(keep, now)[0], ["self_tpm_program"])

    def test_a_firmware_that_always_starts_it_twice_is_said_once(self):
        kinds, keep = self.kinds({**boot(), "step": 1}, boot(2, 12))
        self.assertEqual(kinds, ["self_boots_unseen"])
        for n in range(3, 8):
            kinds, keep = self.kinds(keep, boot(n, 10 + 2 * (n - 1)))
            self.assertEqual(kinds, [])
        self.assertEqual(self.kinds(keep, boot(9, 10 + 2 * 6 + 5))[0], ["self_boots_unseen"])

    def test_a_reset_with_the_server_running(self):
        evs, _keep = bootclock.judge({**boot(), "step": 1}, boot(1, 11))
        self.assertEqual([(e["action"], e["slept"]) for e in evs], [("self_tpm_reset", False)])
        self.assertEqual(bootclock.finding({"at": 1.0, **evs[0]})["sev"], "crit")
        evs, _keep = bootclock.judge({**boot(), "step": 1}, boot(1, 11, slept=60))
        self.assertEqual(bootclock.finding({"at": 1.0, **evs[0]})["sev"], "high")

    def test_waking_up_is_not_a_reset(self):
        evs, keep = bootclock.judge({**boot(), "step": 1}, boot(1, 10, 1, slept=60))
        self.assertEqual([e["action"] for e in evs], ["self_tpm_woke"])
        self.assertEqual(bootclock.finding({"at": 1.0, **evs[0]})["sev"], "info")
        self.assertEqual(self.kinds(keep, boot(1, 10, 1, slept=60))[0], [])
        self.assertEqual(self.kinds(keep, boot(1, 10, 2, slept=60))[0], ["self_tpm_reset"], "sin haber dormido más")

    def test_a_start_after_keeping_the_state_counts_too(self):
        had = {**boot(), "step": 1}
        self.assertEqual(self.kinds(had, boot(2, 10, 1))[0], [])        # una máquina virtual que se cortó
        evs, _k = bootclock.judge(had, boot(2, 11, 1))
        self.assertEqual([(e["action"], e["times"]) for e in evs], [("self_boots_unseen", 1)])
        self.assertEqual(self.kinds({**had, "restart": 5}, boot(2, 11))[0], [])       # durmió cinco veces y reinició

    def test_other_options_are_said_once_by_their_weight(self):
        had = {**boot(), "step": 1}
        evs, keep = bootclock.judge(had, boot(2, 11, cmd=("ro", "init=/bin/sh")))
        self.assertEqual([(e["action"], e["new"], e["gone"], e["weighty"]) for e in evs],
                         [("self_boot_options", ["init=/bin/sh"], ["quiet"], True)])
        self.assertEqual(bootclock.finding({"at": 1.0, **evs[0]})["sev"], "med")
        self.assertEqual(self.kinds(keep, boot(3, 12, cmd=("ro", "init=/bin/sh")))[0], [])
        evs, _k = bootclock.judge(had, boot(2, 11, cmd=("ro",)))
        self.assertEqual(bootclock.finding({"at": 1.0, **evs[0]})["sev"], "info")

    def test_another_measured_boot_is_a_line(self):
        evs, _k = bootclock.judge({**boot(), "step": 1}, boot(2, 11, pcr7="b:bb"))
        self.assertEqual([bootclock.finding({"at": 1.0, **e})["sev"] for e in evs], ["info"])

    def test_without_a_tpm_only_the_options(self):
        now = {"boot": "b", "cmd": ["ro"]}
        self.assertEqual(self.kinds({"boot": "a", "cmd": ["ro"], "step": 1}, now)[0], [])
        self.assertEqual(self.kinds({"boot": "a", "cmd": ["rw"], "step": 1}, now)[0], ["self_boot_options"])

    def test_a_kept_record_without_its_shape_is_nothing(self):
        for bad in (None, [], {}, {"boot": 3}, "x"):
            self.assertIsNone(bootclock.clean(bad))
        got = bootclock.clean({"boot": "a", "reset": True, "restart": -1, "cmd": "x", "pcr7": 4, "step": 99})
        self.assertEqual(got, {"boot": "a", "step": bootclock.STEADY})


class _Boots(_Gate):
    """Un gate que arranca varias veces, con lo que cada vez dice el TPM (None: aquí no hay)."""
    TPM: dict | None = {"reset": 10, "restart": 0, "pcr7": "b:aa"}

    def setUp(self):
        super().setUp()
        self.n, self.asleep, self.tpm = 1, 0.0, dict(self.TPM) if self.TPM else None
        self.cmd, self.closed, self.half = ["ro"], [], "locked"
        for p in (mock.patch.object(selfprotect, "_boot_id", lambda: f"arranque-{self.n}"),
                  mock.patch.object(bootclock, "_slept", lambda: self.asleep),
                  mock.patch.object(bootclock, "see", self.see),
                  mock.patch.object(bootclock, "_close_half", lambda k: self.closed.append(self.n))):
            p.start()
            self.addCleanup(p.stop)

    def see(self):
        if self.tpm == "calla":
            return None
        return {"boot": f"arranque-{self.n}", "cmd": self.cmd, "slept": int(self.asleep), **(self.tpm or {})}

    def reboot(self, resets=1, same=False):
        if self.k is not None:
            self.k.close()
        if not same:
            self.n += 1
            if isinstance(self.tpm, dict):
                self.tpm["reset"] += resets
        return self.up()

    def up(self):
        """Arranca; con TPM, el estado sellado con él se abre como tal."""
        real = tpmseal.state_open

        def opened(name, d):
            verdict, got = real(name, d)
            return ("ok" if verdict == "plain" and self.tpm else verdict), got
        with mock.patch.object(tpmseal, "state_open", opened):
            self.start()
        return self.mine()

    def mine(self):
        return [e["action"] for e in self.k.events if e["action"] in bootclock.EVENTS]

    def paused(self, by="ana", key=AKEY):
        self.assertEqual(self.login(by, key, "maintain", "pause"), by)
        self.assertTrue(pause.start(3600, "cambio de disco", by, now=accounts._now())[0])
        self.assertTrue(self.obeyed())

    def obeyed(self):
        with self.as_guardian():
            return pause.active(accounts._now()) is not None


class WithATPM(_Boots):
    def test_an_ordinary_restart_says_nothing_and_the_pause_goes_on(self):
        self.up()
        self.assertEqual(bootclock.vouched(self.k), "first")
        self.paused()
        for _ in range(3):
            self.assertEqual(self.reboot(), [])
            self.assertEqual(bootclock.vouched(self.k), "tpm")
            self.assertTrue(self.obeyed())

    def test_a_start_without_arx_leaves_the_pause_waiting_for_an_account(self):
        self.up()
        self.paused()
        self.assertEqual(self.reboot(resets=2), ["self_boots_unseen"])
        self.assertIsNone(bootclock.vouched(self.k))
        self.records.clear()
        self.assertFalse(self.obeyed())
        self.assertEqual(self.reboot(same=True), [], "el gate que se reinicia no lo repite")
        self.assertFalse(self.obeyed())
        self.assertEqual(self.login("mperez", KEY, "configure", "protect adopt"), "mperez")
        self.assertEqual(bootclock.vouched(self.k), "account")
        self.assertTrue(self.obeyed())

    def test_a_reset_while_running_closes_the_half_and_waits_for_an_account(self):
        self.up()
        self.reboot()
        self.tpm["reset"] += 1
        bootclock.tick(self.k)
        self.assertEqual(self.mine(), [], "aún no toca mirar")
        self.k._boot_look_at = 0.0
        bootclock.tick(self.k)
        self.assertEqual(self.mine(), ["self_tpm_reset"])
        self.assertEqual(self.closed, [2])
        self.assertIsNone(bootclock.vouched(self.k))
        found = selfprotect.findings([e for e in self.k.events if e["action"] in bootclock.EVENTS])
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_tamper", "crit")])
        self.assertIn("sudo arx protect adopt", found[0]["why"])

    def test_after_sleeping_it_looks_at_once(self):
        self.up()
        self.asleep, self.tpm["restart"] = 30.0, 1
        bootclock.tick(self.k)
        self.assertEqual((self.mine(), self.closed), (["self_tpm_woke"], [1]))
        self.assertEqual(bootclock.vouched(self.k), "first")

    def test_a_tpm_that_does_not_answer_is_asked_again(self):
        self.up()
        self.k.close()
        self.n, self.tpm["reset"] = 2, 11
        told, self.tpm = self.tpm, "calla"
        self.assertEqual(self.up(), [])
        self.assertIsNone(bootclock.vouched(self.k))
        self.assertLessEqual(self.k._boot_look_at - time.monotonic(), bootclock.RETRY_S)
        self.tpm, self.k._boot_look_at = told, 0.0
        bootclock.tick(self.k)
        self.assertEqual((self.mine(), bootclock.vouched(self.k)), ([], "tpm"))

    def test_from_a_state_that_cannot_be_checked_nothing_is_taken(self):
        self.up()
        self.k.close()
        self.n = 2
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("forged", {**d, "boot_by": {
                "boot": "arranque-2", "by": "account"}})):
            self.start()
        self.assertIsNone(bootclock.vouched(self.k))
        bootclock.account(self.k)
        self.assertIsNone(bootclock.vouched(self.k), "sus cuentas tampoco: hay que rehacer lo guardado")
        self.k._boot_before_vouched()
        self.assertEqual(bootclock.vouched(self.k), "account")


class WithoutATPM(_Boots):
    TPM = None

    def test_nothing_waits_without_a_pause_and_nobody_is_told(self):
        self.up()
        self.assertEqual(self.reboot(), [])
        self.k._boot_since -= bootclock.SAY_AFTER_S + 1
        bootclock.tick(self.k)
        self.assertEqual(self.mine(), [])
        self.assertTrue(self.ask({"op": "attest", "file": "mode"})["same"])

    def test_the_pause_waits_and_is_said_once(self):
        self.up()
        self.paused()
        self.assertEqual(self.reboot(), [])
        self.records.clear()
        for _ in range(3):
            self.assertFalse(self.obeyed())
        self.assertEqual(self.records, [])
        self.k._boot_since -= bootclock.SAY_AFTER_S + 1
        bootclock.tick(self.k)
        bootclock.tick(self.k)
        self.assertEqual(self.mine(), ["self_boot_held"])
        self.assertEqual([f["sev"] for f in selfprotect.findings(self.k.events) if f["item"] == "boot"], ["med"])

    def test_only_the_pause_that_the_gate_keeps_waits(self):
        self.up()
        self.reboot()
        t = time.time()
        config.write_json(pause._path(), {"at": t, "until": t + 3600, "by": "root", "reason": "x"})
        got = self.ask({"op": "attest", "file": "pause"})
        self.assertEqual((got["same"], "held" in got), (False, False))

    def test_a_witness_that_agrees_makes_it_go_on(self):
        for by in ("relay", "witness"):
            with self.subTest(by=by):
                self.up() if self.k is None else self.reboot()
                self.paused()
                self.reboot()
                self.assertFalse(self.obeyed())
                self.ask({"op": "boot_heard", "by": by, "back": False})
                self.assertIsNone(bootclock.vouched(self.k), "solo lo dice el guardián")
                with self.as_guardian():
                    self.assertEqual(self.ask({"op": "boot_heard", "by": by, "back": False}), {"ok": True, "by": by})
                self.assertTrue(self.obeyed())
                self.reboot(same=True)
                self.assertEqual(bootclock.vouched(self.k), by)

    def test_a_witness_that_saw_more_leaves_it_to_an_account(self):
        self.up()
        self.paused()
        self.reboot()
        with self.as_guardian():
            self.ask({"op": "boot_heard", "by": "relay", "back": True})
            self.ask({"op": "boot_heard", "by": "witness", "back": False})
        self.assertIsNone(bootclock.vouched(self.k))
        self.assertFalse(self.obeyed())
        self.assertEqual(self.login("ana", AKEY, "maintain", "pause"), "ana")
        self.assertTrue(self.obeyed())

    def test_a_pause_of_this_boot_is_obeyed(self):
        self.up()
        self.reboot()
        self.paused()

    def test_doctor_says_who_answered(self):
        self.up()
        with mock.patch.object(extanchor, "status", lambda: {"enabled": False}), \
                mock.patch.object(witness, "status", lambda: {"targets": []}):
            self.assertEqual(doctor.check_boot({})["status"], doctor.OK)
            self.paused()
            self.reboot()
            got = doctor.check_boot({})
            self.assertEqual(got["status"], doctor.WARN)
            self.assertIn("arx protect adopt", got["fix"])
            self.assertIn("log.public_anchor", got["detail"])


class TheGuardianTellsTheGateWhatAWitnessSaid(unittest.TestCase):
    def setUp(self):
        self.asked = []
        for p in (mock.patch.dict(bootclock._told, {}, clear=True), mock.patch.object(life, "in_guard", lambda: True),
                  mock.patch.object(life, "LEAVING", [None]),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=None: self.asked.append(req) or {"ok": True})):
            p.start()
            self.addCleanup(p.stop)

    def test_once_and_again_only_if_it_gets_worse(self):
        for saw in ([], [], [{"t": "back"}], [], [{"t": "back"}]):
            bootclock.outside("relay", saw)
        self.assertEqual([r["back"] for r in self.asked], [False, True])

    def test_the_witness_only_answers_for_a_beat_that_asked(self):
        got = {"ok": True, "life": {"to": "a" * 32, "nonce": "n", "n": 1, "last": 0, "saw": []}}
        witness._life_heard(got, {"url": "https://x"})
        witness._life_heard({**got, "ok": False}, {"url": "https://x"}, asked=True)
        self.assertEqual(self.asked, [])
        witness._life_heard(got, {"url": "https://x"}, asked=True)
        self.assertEqual([r["by"] for r in self.asked], ["witness"])


class TheRealClock(WithSwTPM):
    def test_a_restart_counts_one_more_and_the_look_is_one_connection(self):
        opened, real = [], tpmseal._Tpm.__enter__
        with mock.patch.object(tpmseal._Tpm, "__enter__", lambda t: opened.append(1) or real(t)):
            a = tpmseal.boot_look()
        self.assertEqual(len(opened), 1)
        self.tpm.restart()
        b = tpmseal.boot_look()
        self.assertEqual((bootclock._starts(a, b), a["pcr7"]), (1, b["pcr7"]))
        self.pcr7_extend()
        self.assertNotEqual(tpmseal.boot_look()["pcr7"], b["pcr7"])

    def test_a_half_left_open_is_closed_and_changed(self):
        k = mock.Mock(_half_rotate_due=None)
        with mock.patch.object(tpmseal, "half_record_path", lambda: mock.Mock(exists=lambda: True)):
            self.redefine()
            self.assertEqual(tpmseal.half_lock_state(), "open")
            bootclock._close_half(k)
            self.assertEqual((tpmseal.half_lock_state(), k._half_rotate_due), ("locked", 0.0))
            k._half_rotate_due = None
            bootclock._close_half(k)
            self.assertIsNone(k._half_rotate_due, "cerrada: no hay por qué cambiarla")

    def test_a_half_the_gate_has_still_to_read_stays_open_and_is_changed_later(self):
        with mock.patch.object(tpmseal, "half_record_path", lambda: mock.Mock(exists=lambda: True)):
            for state in ("error", "held", "denied"):
                k = mock.Mock(_half_rotate_due=None, half_state=state)
                self.redefine()
                bootclock._close_half(k)
                self.assertEqual((tpmseal.half_lock_state(), k._half_rotate_due), ("open", 0.0), state)


if __name__ == "__main__":
    unittest.main()
