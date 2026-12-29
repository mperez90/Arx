"""0.1.2 · gatesign: the signing keys of Arx (witness.key, node.key, logchain.key, logchain.sign) live with the gate.
The gate signs for the guardian, for the ExecStopPost of arx.service and for the CLI with an account permission, only the
kinds of message it expects and with their fields checked; the pinned set lists the keys; the incident log waits for
the gate and loses nothing; the witness tells a removal with a permit from one without it and vouches for it when the
host pairs again.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import config, consensus, ed25519, statefile, tpmseal  # noqa: E402
from arx.modules import arxprog, bpflsm, gatesign, logchain, peers, response, selfprotect, witness  # noqa: E402
from arx.modules import witness_cli as wcli  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402
from _cuentas_fake import CLI, GUARD, KEY, _Gate  # noqa: E402

STOP = 3333
BOOT = "6c0b2f7e-1d2a-4c55-9a7e-6a1f0e2d3c4b"
STARTED = {GUARD: 1_700_000_100.0, CLI: 1_700_000_200.0, STOP: 1_700_000_300.0}


class _Signed(_Gate):
    """A gate with its signer, its keys in a state directory of the test, and processes that ask it."""

    def setUp(self):
        super().setUp()
        self.addCleanup(gatesign._HELD.__setitem__, 0, gatesign._HELD[0])
        gatesign._HELD[0] = True
        self.addCleanup(gatesign._PUBS.clear)
        self.addCleanup(gatesign._AUTH.clear)
        gatesign._PUBS.clear()
        gatesign._AUTH.clear()
        logchain._gate_changed()
        self.addCleanup(logchain._gate_changed)
        # lo que quede esperando al gate en la cola del registro no pasa a la prueba siguiente
        self.addCleanup(logchain._queue.clear)
        self.addCleanup(logchain._gate_wait.update, since=None, unsealed=0, waited=0)
        # y un disco lleno que apuntó otra prueba no para aquí el avance de la llave
        for p in (mock.patch.dict(config._unwritable, since=None), mock.patch.dict(config._unwritable_paths, clear=True),
                  mock.patch.object(gatesign, "proc_started", lambda pid: STARTED.get(pid)),
                  mock.patch.object(gatesign, "_boot_id", lambda: BOOT),
                  mock.patch.object(selfprotect, "verified_stop_post",
                                    lambda pid, pidfd=None, accepted=None, **kw: pid == STOP),
                  mock.patch.object(config, "_degrade", [True]),      # el proceso de las pruebas hace de guardián
                  mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: GUARD
                                    if unit == "arx.service" else None),
                  mock.patch.object(tpmseal, "available", lambda: False)):
            p.start()
            self.addCleanup(p.stop)
        self.start()
        self.k.signer = gatesign.Signer(self.k)
        self.addCleanup(self.k.signer.close)

    def beat(self, pid=GUARD, source="service", state="running", **extra):
        pub = ed25519.public_key(self.k.signer.seed(gatesign.WITNESS)).hex()
        return {"v": 1, "type": "beat", "agent": witness.agent_id(pub), "source": source, "pid": pid,
                "started": STARTED[pid], "boot_id": BOOT, "state": state, "hseq": 1, "why": None, "entries": [],
                **extra}

    def sign(self, beat, pid=GUARD):
        self.pid = pid
        return self.ask({"op": "sign_beat", "data": {"beat": beat}, **gatesign._AUTH})

    def grant(self, perm, action):
        creds = self.login("mperez", KEY, perm=perm, action=action, creds=True)
        self.assertIsNotNone(creds)
        gatesign.set_auth(creds.gate)


class TheGateSignsHeartbeats(_Signed):
    def test_the_guardian_gets_its_beat_signed_over_what_the_gate_read(self):
        b = self.beat()
        r = self.sign(b)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["add"], {"signer": "gate"})
        pub = bytes.fromhex(ed25519.public_key(self.k.signer.seed(gatesign.WITNESS)).hex())
        self.assertTrue(ed25519.verify(pub, consensus.canonical({**b, **r["add"]}), bytes.fromhex(r["sig"])))

    def test_through_the_client_the_beat_opens_with_the_public_key(self):
        self.pid = GUARD
        sealed = gatesign.seal_beat(self.beat())
        got = consensus.unseal(sealed, gatesign.pubs()[gatesign.WITNESS])
        self.assertEqual((got or {}).get("signer"), "gate")

    def test_a_beat_that_is_not_the_callers_is_not_signed(self):
        cases = {"pid": {**self.beat(), "pid": CLI}, "started": {**self.beat(), "started": 5.0},
                 "boot": {**self.beat(), "boot_id": "otro"}, "source": self.beat(source="cli"),
                 "state": self.beat(state="frozen"), "agent": {**self.beat(), "agent": "0" * 32},
                 "hseq": {**self.beat(), "hseq": 0}, "entries": {**self.beat(), "entries": [1]}}
        for why, b in cases.items():
            r = self.sign(b)
            self.assertFalse(r["ok"], why)
            self.assertEqual(r["why"], why)

    def test_the_guardian_gives_its_own_last_beat_as_it_leaves(self):
        r = self.sign(self.beat(state="stopped", why="upgrade"))   # service.goodbye: ya no lo da su ExecStopPost
        self.assertTrue(r["ok"], r)

    def test_the_last_beat_the_guardian_really_sends_is_signed_and_judged(self):
        """witness.final desde el propio guardián: con su cuenta («stop») y con lo que el gate avala de su motivo."""
        last = self.beat(source="stop", state="stopped", why="shutdown")
        with mock.patch.object(selfprotect, "shutting_down", lambda *a, **k: True):
            r = self.sign(last)
        self.assertTrue(r["ok"], r)
        self.assertIs(r["add"]["vouched"], True)
        with mock.patch.object(selfprotect, "shutting_down", lambda *a, **k: False):
            r = self.sign(last)
        self.assertTrue(r["ok"], r)
        self.assertIs(r["add"]["vouched"], False)
        r = self.sign(self.beat(source="stop", why=None))          # en marcha, solo con su propia cuenta
        self.assertEqual((r["ok"], r["why"]), (False, "source"))

    def test_what_only_the_gate_says_is_not_taken_from_the_caller(self):
        for extra in ({"removed": {"what": "remove"}}, {"signer": "gate"}):
            r = self.sign({**self.beat(), **extra})
            self.assertEqual((r["ok"], r["why"]), (False, "beat"))

    def test_a_process_with_no_role_and_no_permission_gets_nothing(self):
        r = self.sign(self.beat(pid=CLI, source="cli"), pid=CLI)
        self.assertEqual((r["ok"], r["why"]), (False, "who"))

    def test_the_cli_signs_with_the_permission_of_its_own_command(self):
        self.pid = CLI
        self.grant("maintain", "witness test")
        self.assertTrue(self.sign(self.beat(pid=CLI, source="cli"), pid=CLI)["ok"])
        r = self.sign(self.beat(pid=CLI, source="cli", state="stopped", why="witness_removed"), pid=CLI)
        self.assertEqual((r["ok"], r["why"]), (False, "who"))      # quitar un testigo pide «configure»
        self.pid = CLI
        self.grant("configure", "witness remove")
        r = self.sign(self.beat(pid=CLI, source="cli", state="stopped", why="witness_removed"), pid=CLI)
        self.assertTrue(r["ok"])
        self.assertIs(r["add"]["vouched"], True)                  # lo avala el permiso de esa orden

    def test_a_stop_from_the_cli_is_only_the_removal_of_a_witness(self):
        self.pid = CLI
        self.grant("configure", "witness remove")
        for why in ("upgrade", "shutdown", None):
            r = self.sign(self.beat(pid=CLI, source="cli", state="stopped", why=why), pid=CLI)
            self.assertFalse(r["ok"], why)

    def test_only_the_gate_says_who_signed_and_what_it_vouches_for(self):
        for extra in ({"vouched": True}, {"signer": "gate"}, {"removed": {"what": "remove"}}):
            self.assertEqual(self.k.signer.beat_problem({**self.beat(), **extra}, gatesign.SERVICE, GUARD), "beat",
                             extra)
        self.assertIsNone(self.k.signer.beat_problem(self.beat(), gatesign.SERVICE, GUARD))

    def test_the_command_is_not_enough_without_its_permission(self):
        self.pid = CLI
        self.grant("decide", "witness test")
        r = self.sign(self.beat(pid=CLI, source="cli"), pid=CLI)
        self.assertEqual((r["ok"], r["why"]), (False, "who"))

    def test_a_permission_for_another_command_does_not_sign_beats(self):
        self.pid = CLI
        self.grant("configure", "witness add")
        r = self.sign(self.beat(pid=CLI, source="cli"), pid=CLI)
        self.assertEqual((r["ok"], r["why"]), (False, "who"))

    def test_the_last_beat_of_a_removal_with_a_permit_says_so(self):
        self.k.permits["remove"] = {"what": "remove", "by": "mperez", "until": time.time() + 600,
                                    "used_at": time.time() - 5}
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            mine = self.sign(self.beat(source="stop", state="stopped", why="uninstall"))   # el guardián, al irse
            self.assertEqual((mine["add"]["removed"]["who"], mine["add"]["vouched"]), ("mperez", True))
            r = self.sign(self.beat(pid=STOP, source="stop", state="stopped", why="uninstall"), pid=STOP)
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["add"]["removed"]["who"], "mperez")
            self.assertEqual(r["add"]["removed"]["boot_id"], BOOT)
            other = self.sign(self.beat(pid=STOP, source="stop", state="stopped", why="shutdown"), pid=STOP)
            self.assertNotIn("removed", other["add"])
        self.k.permits["remove"]["used_at"] = None
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            r = self.sign(self.beat(pid=STOP, source="stop", state="stopped", why="uninstall"), pid=STOP)
        self.assertNotIn("removed", r["add"])


class TheGateSignsNodeMessages(_Signed):
    def obj(self, **kw):
        node = ed25519.public_key(self.k.signer.seed(gatesign.NODE)).hex()
        return {"ctx": "arx-beat-v1", "net": "arx-net", "at": int(time.time()), "node": node, **kw}

    def node(self, obj, pid=GUARD):
        self.pid = pid
        return self.ask({"op": "sign_node", "data": {"obj": obj}, **gatesign._AUTH})

    def test_only_the_kinds_of_message_a_node_sends(self):
        self.assertTrue(self.node(self.obj())["ok"])
        self.assertEqual(self.node(self.obj(ctx="arx-witness-pair"))["why"], "ctx")
        self.assertEqual(self.node(self.obj(node="ab" * 32))["why"], "node")
        self.assertEqual(self.node(self.obj(at=int(time.time()) - 7200))["why"], "at")

    def test_a_vote_is_signed_for_its_juror(self):
        node = ed25519.public_key(self.k.signer.seed(gatesign.NODE)).hex()
        v = {"ctx": "arx-vote-v1", "net": "arx-net", "at": int(time.time()), "juror": node}
        self.assertTrue(self.node(v)["ok"])

    def test_the_cli_needs_the_permission_of_a_sync(self):
        self.assertEqual(self.node(self.obj(), pid=CLI)["why"], "who")
        self.pid = CLI
        self.grant("configure", "network sync")
        self.assertTrue(self.node(self.obj(), pid=CLI)["ok"])

    def test_the_gate_opens_what_was_wrapped_for_this_node(self):
        from arx import sealbox
        pubs = self.k.signer.pubs()
        key = bytes(range(32))
        sha = "ab" * 32
        wrap = sealbox.wrap_key(key, "arx-net", "case-1", sha, pubs[gatesign.NODE], pubs[gatesign.X25519])
        self.pid = GUARD
        self.assertEqual(gatesign.unwrap_key(wrap, "arx-net", "case-1", sha), key)
        ident = peers.identity()
        self.assertIsNone(ident["x_secret"])
        self.assertEqual(ident["x25519"], pubs[gatesign.X25519])
        self.assertEqual(peers._unwrap(ident, wrap, "arx-net", "case-1", sha), key)
        other = sealbox.wrap_key(key, "arx-net", "case-1", sha, "cd" * 32, pubs[gatesign.X25519])
        with self.assertRaises(ValueError):
            gatesign.unwrap_key(other, "arx-net", "case-1", sha)    # envuelta para otro jurado
        with self.assertRaises(ValueError):
            gatesign.unwrap_key(wrap, "arx-net", "case-2", sha)
        self.pid = CLI
        with self.assertRaises(ValueError):
            gatesign.unwrap_key(wrap, "arx-net", "case-1", sha)    # sin papel
        self.grant("configure", "network sync")
        self.assertEqual(gatesign.unwrap_key(wrap, "arx-net", "case-1", sha), key)

    def test_through_consensus_the_seal_opens_with_the_node_key(self):
        self.pid = GUARD
        sealed = consensus.node_seal(self.obj())
        self.assertIsNotNone(consensus.unseal(sealed, consensus.node_public()))
        self.assertIsNone(peers.identity()["secret"])


class TheLogIsSealedByTheGate(_Signed):
    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"

    def test_a_chain_sealed_by_the_gate_is_the_chain_its_key_verifies(self):
        t = [time.time()]
        with mock.patch.object(logchain.time, "time", lambda: t[0]):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": -1})
            a = logchain.anchor()                     # el guardián: la llave de la época de ahora
            for i in range(6):
                t[0] += logchain.LINE_EPOCH_S + logchain.HOT_EPOCH_S + 1
                logchain.append(self.path, {"kind": "incident", "sev": "high" if i % 2 else "low", "n": i})
        kinds = [json.loads(x).get("kind") for x in self.path.read_bytes().split(b"\n") if x]
        self.assertIn("log_epoch", kinds)
        self.assertGreater(logchain._load_state()["ep"], a["ep"])
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path, anchor_key=(a["id"], a["ep"], bytes.fromhex(a["key"])))
            pub = logchain.verify_public(self.path, pk0=logchain.public_anchor()["pk0"])
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["mac_ok"], rep["sealed"])
        self.assertTrue(pub["ok"], pub)

    def test_verify_here_asks_the_gate_for_the_epoch_of_now(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        rep = logchain.verify(self.path)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertGreaterEqual(rep["mac_ok"], 1)
        raw = self.path.read_bytes().replace(b'"sev": "low"', b'"sev": "info"')
        self.path.write_bytes(raw)
        rep = logchain.verify(self.path)
        self.assertFalse(rep["ok"])

    def test_lines_other_commands_wrote_wait_for_the_guardian(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        logchain.append_unsealed(self.path, {"kind": "account_authorized", "sev": "info"}, "cli")
        rep = logchain.verify(self.path)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["waiting"], 1)
        with mock.patch.object(config, "_degrade", [True]):
            logchain.tick(path=self.path)          # el repaso del guardián las ata
        rep = logchain.verify(self.path)
        self.assertEqual((rep["ok"], rep["waiting"]), (True, 0))
        self.assertIn(b"log_unsealed_bound", self.path.read_bytes())
        with mock.patch.object(gatesign, "_HELD", [False]):
            logchain.append_unsealed(self.path, {"kind": "account_authorized", "sev": "info"}, "cli")
            self.assertFalse(logchain.verify(self.path)["ok"])   # con la llave aquí, como siempre

    def test_they_wait_too_when_the_gate_does_not_answer_a_command(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        logchain.append_unsealed(self.path, {"kind": "account_authorized", "sev": "info"}, "cli")
        with mock.patch.object(gatesign, "ask", side_effect=gatesign.Unavailable("silent")):
            rep = logchain.verify(self.path)
            self.assertEqual((rep["ok"], rep["waiting"]), (True, 1), rep["problems"])
            raw = self.path.read_bytes()
            self.path.write_bytes(raw + b"x\n")                  # no es de una orden de Arx
            self.assertFalse(logchain.verify(self.path)["ok"])
            self.path.write_bytes(raw.split(b"\n")[0][:-9] + b"\n")
            self.assertFalse(logchain.verify(self.path)["ok"])

    def test_what_a_command_writes_says_who_seals_it(self):
        """El gate solo sella lo del guardián: la línea de una orden lo dice así, y se ata igual."""
        at = logchain._now_iso()
        logchain.append(self.path, {"kind": "incident", "sev": "low", "at": at})
        self.pid = CLI
        with mock.patch.object(config, "_degrade", [False]):              # una orden, no el servicio
            self.assertEqual(logchain.record(self.path, {"kind": "account_authorized", "sev": "info",
                                                          "at": at}), {})
        raw = self.path.read_bytes()
        self.assertIn(b"written by a command of Arx", raw)
        self.assertNotIn(b"Unavailable", raw)
        self.assertEqual(logchain.verify(self.path)["waiting"], 1)
        lab = [sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lab", "systemd",
                                            "sealed.py"), "0", str(self.path)]
        seen = lambda: subprocess.run(lab, capture_output=True, text=True).stdout.split("\n")[0].strip()  # noqa: E731
        self.assertEqual(seen(), "2 líneas nuevas, 0 atadas por el guardián, 1 sin sellar")
        self.pid = GUARD
        with mock.patch.object(config, "_degrade", [True]):
            logchain.tick(path=self.path)
        rep = logchain.verify(self.path)
        self.assertEqual((rep["ok"], rep["waiting"]), (True, 0))
        self.assertEqual(seen(), "3 líneas nuevas, 1 atadas por el guardián, 0 sin sellar")
        self.path.write_bytes(self.path.read_bytes().replace(b"account_authorized", b"account_authorizeX"))
        self.assertEqual(seen(), "3 líneas nuevas, 0 atadas por el guardián, 1 sin sellar")   # cambiada después

    def test_only_the_guardian_or_the_stop_of_its_unit_move_the_keys(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        ep = logchain._gate_state(fresh=True)["ep"]
        for pid in (CLI, 7777):
            self.pid = pid
            for op, extra in (("lc_seal", {"data": {"ep": ep, "seq": 0, "head": "0" * 64, "kd2": None,
                                                    "items": [[{"kind": "x"}, None]]}}),
                              ("lc_evolve", {"ep": ep}), ("lc_genesis", {}), ("lc_anchor", {}),
                              ("lc_cert", {"id": "a", "seq": 0, "head": "h", "ep": 1, "keep": "k"})):
                self.assertEqual(self.ask({"op": op, **extra})["why"], "who", (pid, op))
        self.pid = STOP
        st = logchain._load_state()
        r = self.ask({"op": "lc_seal", "data": {"ep": ep, "seq": st["seq"], "head": st["head"], "kd2": st.get("kd2"),
                                                "items": [[{"kind": "x"}, None]]}})
        self.assertTrue(r["ok"], r)
        self.assertTrue(self.ask({"op": "lc_state"})["ok"])
        for op, extra in (("lc_evolve", {"ep": ep}), ("lc_genesis", {}), ("lc_rekey", {"ep": ep}),
                          ("lc_sign_start", {"ep": ep + 1}), ("lc_promote", {"ep": ep, "next": "ab" * 32}),
                          ("lc_discard", {}), ("lc_cert", {"id": "a", "seq": 0, "head": "h", "ep": 1, "keep": "k"})):
            self.assertEqual(self.ask({"op": op, **extra})["why"], "who", op)   # la parada solo sella

    def test_the_anchor_for_the_cli_needs_configure(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        self.pid = CLI
        self.grant("maintain", "witness test")
        self.assertEqual(logchain.anchor(), {})
        self.pid = CLI
        self.grant("configure", "log anchor")
        a = logchain.anchor()
        self.assertEqual(len(a.get("key") or ""), 64)

    def test_the_check_is_open_to_anyone_with_a_cap(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        body = logchain.parse(self.path.read_bytes().split(b"\n")[-2])
        self.pid = CLI
        self.assertEqual(self.ask({"op": "lc_check", "data": {"bodies": [body]}})["checks"], [True])
        forged = {**body, "sev": "crit"}
        self.assertEqual(self.ask({"op": "lc_check", "data": {"bodies": [forged]}})["checks"], [False])
        with mock.patch.object(gatesign, "CHECK_PER_MIN", 3):
            self.k.signer.checks.clear()
            got = [self.ask({"op": "lc_check", "data": {"bodies": [body]}}).get("why") for _ in range(4)]
            self.assertEqual(got[-1], "cap")
            self.pid = GUARD
            self.assertTrue(all(self.ask({"op": "lc_check", "data": {"bodies": [body]}})["ok"] for _ in range(5)))

    def test_a_seal_for_another_epoch_is_refused(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        st = logchain._load_state()
        ep = logchain._gate_state(fresh=True)["ep"]
        r = self.ask({"op": "lc_seal", "data": {"ep": ep + 1, "seq": st["seq"], "head": st["head"], "kd2": None,
                                                "items": [[{"kind": "x"}, None]]}})
        self.assertEqual((r["ok"], r["why"]), (False, "ep"))


class TheLogKeyMadeOutsideTheGateIsReplaced(_Signed):
    def setUp(self):
        super().setUp()
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"
        with mock.patch.object(gatesign, "_HELD", [False]):     # `arx setup`, antes del servicio y del gate
            for i in range(3):
                logchain.append(self.path, {"kind": "incident", "sev": "low", "n": i})
            self.old = logchain.anchor_local()
        self.pid = GUARD

    def kinds(self):
        return [json.loads(x).get("kind") for x in self.path.read_bytes().split(b"\n") if x]

    def test_the_first_lines_of_the_guardian_replace_it_and_the_chain_still_verifies(self):
        self.assertTrue(logchain._gate_state(fresh=True)["rekey"])
        t = time.time()
        with mock.patch.object(logchain.time, "time", lambda: t + 1):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.assertIn("log_rekey", self.kinds())
        st = logchain._load_state()
        self.assertEqual(st["rekey_ep"], self.old["ep"] + 1)
        self.assertEqual(logchain.head()["rekey_ep"], self.old["ep"] + 1)
        self.assertFalse(logchain._gate_state(fresh=True)["rekey"])
        new = logchain.anchor_local()
        derived = logchain.key_at(bytes.fromhex(self.old["key"]), self.old["ep"], new["ep"], st["head"], st.get("kd2"))
        self.assertNotEqual(derived.hex(), new["key"])          # no sale de la de antes
        with mock.patch.object(logchain.time, "time", lambda: t + 30):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 4})
        anchor = (self.old["id"], self.old["ep"], bytes.fromhex(self.old["key"]))
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path, anchor_key=anchor)
            fresh = logchain.verify(self.path, anchor_key=(new["id"], new["ep"], bytes.fromhex(new["key"])))
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertTrue(fresh["ok"], fresh["problems"])
        self.assertGreater(fresh["mac_ok"], 0)
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 5})
        self.assertEqual(self.kinds().count("log_rekey"), 1)   # una vez

    def test_not_while_a_witness_cannot_follow(self):
        config.save_config({"witness": {"targets": [{"url": "https://w.example:8445", "pin": "ab" * 32}]}})
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.assertNotIn("log_rekey", self.kinds())
        witness._update_target("https://w.example:8445", rekey=True)
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 4})
        self.assertIn("log_rekey", self.kinds())

    def test_a_rekey_line_that_does_not_carry_the_seal_moves_nothing(self):
        with mock.patch.object(gatesign, "_HELD", [False]):
            st = logchain._load_state()
            k = logchain._read_key_file()
            fake = {"kind": "log_rekey", "sev": "info", "from_ep": k[0] + 1,
                    logchain.FIELD: {"seq": st["seq"] + 1, "ep": k[0], "prev": st["head"], "mac": "0" * 64}}
            with open(self.path, "ab") as f:
                f.write((json.dumps(fake) + "\n").encode())
            rep = logchain.verify(self.path, local=False,
                                  anchor_key=(self.old["id"], self.old["ep"], bytes.fromhex(self.old["key"])))
        self.assertFalse(rep["ok"])

    def test_the_witness_follows_the_new_key(self):
        base = Path(self.tmp) / "w"
        w = ws.Witness(base, notify_fn=lambda t: None, quiet=True)
        pub = self.k.signer.pub(gatesign.WITNESS)
        aid = witness.agent_id(pub)
        w.agents[aid] = {"id": aid, "pub": pub, "host": "h", "chain": {
            "id": self.old["id"], "seq": self.old["seq"], "head": self.old["head"], "ep": self.old["ep"],
            "key": self.old["key"], "key_ep": self.old["ep"], "anchor": dict(self.old)}, "hseq": 0, "alerted": {},
            "last": {}, "status": "ok", "copy_lines": 0}
        url = "https://w.example:8445"
        config.save_config({"witness": {"targets": [{"url": url, "pin": "ab" * 32}]}})
        witness._update_target(url, rekey=True)
        t = time.time()
        with mock.patch.object(logchain.time, "time", lambda: t + 1):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        rekey_ep = logchain.head()["rekey_ep"]
        with mock.patch.object(logchain.time, "time", lambda: t + 30):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 4})
        self.assertEqual(logchain.head()["ep"], rekey_ep)    # no avanza hasta que el testigo la tenga
        lines = [x.decode() for x in self.path.read_bytes().split(b"\n")
                 if x and json.loads(x).get(logchain.FIELD, {}).get("seq", -1) > self.old["seq"]]
        sec = self.k.signer.seed(gatesign.WITNESS)
        anc = {**logchain.anchor_local(), "rekey": True}
        beat = {**self.beat(), "agent": aid, "hseq": 1, "entries": lines, "anchor": anc, "chain": logchain.head()}
        status, out = w.beat({"agent": aid, "sealed": consensus.seal(beat, sec)})
        self.assertEqual(status, 200, out)
        self.assertEqual(out["ack"]["rekey_ep"], anc["ep"])
        self.assertGreaterEqual(w.agents[aid]["chain"]["key_ep"], rekey_ep)   # sigue ya con la nueva
        events = (base / "events.jsonl").read_bytes().decode()
        self.assertNotIn('"crit"', events)
        rep = w.verify_copy(aid)
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["mac_ok"], rep["sealed"])
        witness._update_target(url, wrekey=out["ack"]["rekey_ep"])
        with mock.patch.object(logchain.time, "time", lambda: t + 60):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 5})
        self.assertGreater(logchain.head()["ep"], rekey_ep)  # y en cuanto la tiene, sigue

    def test_the_new_key_goes_to_each_witness_until_it_has_it(self):
        url = "https://w.example:8445"
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        head = logchain.head()
        got = witness.rekey_anchor(url, head)
        self.assertEqual((got["id"], got["rekey"]), (head["id"], True))
        self.assertGreaterEqual(got["ep"], head["rekey_ep"])
        witness._update_target(url, wrekey=head["rekey_ep"])
        self.assertIsNone(witness.rekey_anchor(url, head))
        self.assertIsNone(witness.rekey_anchor(url, {k: v for k, v in head.items() if k != "rekey_ep"}))


class NotReadOutsideTheGate(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        (self.d / "s").mkdir()
        (self.d / "c").mkdir()
        self.addCleanup(gatesign._HELD.__setitem__, 0, gatesign._HELD[0])
        logchain._gate_changed()
        self.addCleanup(logchain._gate_changed)

    def test_a_key_the_kernel_does_not_let_open_is_not_a_missing_key(self):
        path = self.d / "s" / "witness.key"
        path.write_text("ab" * 32 + "\n", encoding="ascii")
        signer = gatesign.Signer(None)
        self.addCleanup(signer.close)
        real = os.open

        def denied(p, *a, **kw):
            if str(p).endswith(("witness.key", "logchain.key")):
                raise PermissionError(1, "Operation not permitted", str(p))
            return real(p, *a, **kw)
        with mock.patch.object(gatesign.os, "open", denied):
            with self.assertRaises(gatesign.Waiting):
                signer.seed(gatesign.WITNESS)
        self.assertEqual(path.read_text(encoding="ascii"), "ab" * 32 + "\n")
        with mock.patch.object(logchain.os, "open", denied):
            with self.assertRaises(PermissionError):
                logchain._read_key_file()

    def test_with_the_key_denied_here_the_log_does_not_start_over(self):
        gatesign._HELD[0] = False
        log = self.d / "s" / "incidents.jsonl"
        logchain.append(log, {"kind": "incident", "sev": "low"})
        chain = logchain._load_state()["id"]
        real = os.open

        def denied(p, *a, **kw):
            if str(p).endswith("logchain.key"):
                raise PermissionError(1, "Operation not permitted", str(p))
            return real(p, *a, **kw)
        with mock.patch.object(logchain.os, "open", denied):
            with self.assertRaises(PermissionError):
                logchain.append(log, {"kind": "incident", "sev": "low"})
        self.assertEqual(logchain._load_state()["id"], chain)
        self.assertNotIn(b"log_chain_restart", log.read_bytes())

    def test_held_where_the_gate_is_installed_or_says_so(self):
        gatesign._HELD[0] = None
        unit = self.d / "arx-gate.service"
        with mock.patch.object(gatesign, "_gate_unit", lambda: str(unit)):
            self.assertFalse(gatesign.held())
            unit.write_text("[Unit]\n", encoding="ascii")
            self.assertTrue(gatesign.held())
            unit.unlink()
            config.write_json(self.d / "s" / "gate-auth.json", {"keys": {"held": True}})
            self.assertTrue(gatesign.held())
            signer = gatesign.Signer(None)
            try:
                self.assertFalse(gatesign.held())    # el gate mismo las lee
            finally:
                signer.close()

    def test_the_keys_the_gate_holds_are_not_made_nor_set_aside_here(self):
        from arx import consensus
        from arx.modules import peers
        for read, name in ((witness.secret, "witness.key"), (consensus.node_secret, "node.key"), (peers.x25519_secret, "node.x25519")):
            path = self.d / "s" / name
            with self.subTest(name):
                gatesign._HELD[0] = True
                with self.assertRaises(gatesign.Unavailable):
                    read()
                self.assertFalse(path.exists())
                path.write_text("ab" * 9, encoding="ascii")        # a medias: del gate
                with self.assertRaises(gatesign.Unavailable):
                    read()
                self.assertEqual(sorted(p.name for p in path.parent.glob(name + "*")), [name])
                path.unlink()
                gatesign._HELD[0] = False                          # sin gate, la de siempre
                self.assertEqual(read(), read())
                self.assertEqual(len(read()), 32)

    def test_without_the_gate_no_beat_goes_out(self):
        gatesign._HELD[0] = True
        config.save_config({"witness": {"targets": [{"url": "https://w.example:8445", "pin": "ab" * 32}]}})
        sent = []
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **kw: None), \
                mock.patch.object(witness, "post", lambda *a, **kw: sent.append(a) or {"ok": True}):
            out = witness.beat_once()
        self.assertEqual(sent, [])
        self.assertIn("gate", str(out["https://w.example:8445"].get("last_error")))


class TheLogWaitsForTheGate(_Signed):
    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"
        p = mock.patch.object(config, "_degrade", [True])
        p.start()
        self.addCleanup(p.stop)
        for name in ("_queue", "_qindex"):
            v = getattr(logchain, name)
            self.addCleanup(v.clear)
            v.clear()
        self.addCleanup(logchain._gate_wait.update, since=None, unsealed=0, waited=0)
        response.record({"kind": "incident", "sev": "low", "n": -1})   # la cadena ya existe

    def lines(self):
        return [json.loads(x) for x in self.path.read_bytes().split(b"\n") if x]

    def test_lines_wait_in_order_and_none_is_lost(self):
        gate = self.k
        self.k = None                                   # el gate no contesta
        for i in range(3):
            self.assertEqual(logchain.record(self.path, {"kind": "incident", "sev": "low", "n": i}), {"queued": True})
        self.assertEqual([x.get("n") for x in self.lines() if x.get("kind") == "incident"], [-1])
        t = time.time() + logchain.GATE_WAIT_S + 1
        with mock.patch.object(logchain.time, "time", lambda: t):
            response.record({"kind": "incident", "sev": "low", "n": 3})
        unsealed = [x.get("n") for x in self.lines() if x.get("kind") == "incident" and
                    set(x.get(logchain.FIELD) or {}) == {"error"}]
        self.assertEqual(unsealed, [0, 1, 2])
        self.k = gate                                   # vuelve: el repaso siguiente lo vuelca y lo dice
        logchain.tick(path=self.path)
        self.assertIn("log_gate_late", [x.get("kind") for x in self.lines()])
        response.record({"kind": "incident", "sev": "low", "n": 4})
        got = [x for x in self.lines() if x.get("kind") in ("incident", "log_gate_late")]
        self.assertEqual([x.get("n") for x in got if x.get("kind") == "incident"], [-1, 0, 1, 2, 3, 4])
        self.assertIn("log_gate_late", [x.get("kind") for x in got])
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_more_than_the_queue_holds_goes_out_unsealed(self):
        self.k = None
        with mock.patch.object(logchain, "QUEUE_MAX", 2):
            for i in range(5):
                response.record({"kind": "incident", "sev": "low", "n": i})
        self.assertLessEqual(len(logchain._queue), 2)
        self.assertEqual([x.get("n") for x in self.lines() if x.get("kind") == "incident"][1:], [0, 1, 2])

    def incidents(self):
        return [x for x in self.lines() if x.get("kind") == "incident"]

    def test_while_the_gate_waits_for_its_set_lines_wait_and_come_back_sealed_with_their_time(self):
        self.k.signer.starting = True                   # recién arrancado: contesta «waiting» a lo del registro
        ats = []
        for i in range(3):
            at = f"2026-12-23T10:00:0{i}+00:00"
            ats.append(at)
            self.assertEqual(logchain.record(self.path, {"at": at, "kind": "incident", "sev": "low", "n": i}),
                             {"queued": True})
        logchain.flush_queued(self.path)               # el guardián lo intenta otra vez en su vuelta: sigue esperando
        self.assertEqual([x.get("n") for x in self.incidents()], [-1])
        self.assertEqual([q["entry"]["n"] for q in logchain._queue], [0, 1, 2])
        self.k.signer.starting = False                  # ya sabe que no espera ningún conjunto: sella
        logchain.tick(path=self.path)
        got = self.incidents()
        self.assertEqual([x.get("n") for x in got], [-1, 0, 1, 2])
        self.assertEqual([x.get("at") for x in got[1:]], ats)             # la hora en que ocurrieron
        self.assertTrue(all(set(x.get(logchain.FIELD) or {}) != {"error"} for x in got[1:]))   # selladas
        self.assertIn("log_gate_late", [x.get("kind") for x in self.lines()])
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_what_does_not_fit_while_it_waits_is_in_the_chain_unsealed_and_said(self):
        self.k.signer.starting = True
        with mock.patch.object(logchain, "QUEUE_MAX", 2):
            for i in range(6):
                response.record({"kind": "incident", "sev": "low", "n": i})
        self.assertLessEqual(len(logchain._queue), 2)
        self.k.signer.starting = False
        logchain.tick(path=self.path)
        got = self.incidents()
        self.assertEqual([x.get("n") for x in got], [-1, 0, 1, 2, 3, 4, 5])   # nada se pierde, en orden
        unsealed = [x.get("n") for x in got if set(x.get(logchain.FIELD) or {}) == {"error"}]
        self.assertEqual(unsealed, [0, 1, 2, 3])
        late = [x for x in self.lines() if x.get("kind") == "log_gate_late"][-1]
        self.assertEqual(late.get("unsealed"), 4)                           # dicho, sellado, en la propia cadena
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_the_date_of_a_line_is_always_iso(self):
        for at, want in ((1798453272, "2026-12-28T10:21:12+00:00"), (1798453272.5, "2026-12-28T10:21:12"),
                         ("2026-12-23T11:00:00+00:00", "2026-12-23T11:00:00+00:00")):
            response.record({"at": at, "kind": "incident", "sev": "low", "n": 9})
            self.assertTrue(self.incidents()[-1]["at"].startswith(want), self.incidents()[-1]["at"])
        for at in (None, True, 3, "ayer", 1e300, float("nan")):
            response.record({"at": at, "kind": "incident", "sev": "low", "n": 9})
            self.assertIsNotNone(response._parse_dt(self.incidents()[-1]["at"]))

    def test_a_guardian_that_stops_while_the_gate_waits_loses_no_line(self):
        self.k.signer.starting = True
        for i in range(3):
            response.record({"at": f"2026-12-23T11:00:0{i}+00:00", "kind": "incident", "sev": "low", "n": i})
        self.assertEqual(logchain.leave_queue(self.path), 0)                # al parar: al fichero, sin sellar
        got = self.incidents()
        self.assertEqual([x.get("n") for x in got], [-1, 0, 1, 2])
        self.assertEqual([x.get("at") for x in got[1:]], [f"2026-12-23T11:00:0{i}+00:00" for i in range(3)])
        self.assertEqual({tuple(set(x.get(logchain.FIELD) or {})) for x in got[1:]}, {("error",)})
        for name in ("_queue", "_qindex"):                                  # el guardián siguiente, sin su memoria
            getattr(logchain, name).clear()
        logchain._gate_wait.update(since=None, unsealed=0, waited=0)
        self.k.signer.starting = False
        response.record({"kind": "incident", "sev": "low", "n": 3})        # sellada: ata lo de antes
        self.assertEqual([x.get("n") for x in self.incidents()], [-1, 0, 1, 2, 3])
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path)
        self.assertTrue(rep["ok"], rep["problems"])

    def test_a_guardian_that_stops_once_the_gate_seals_again_writes_them_sealed(self):
        self.k.signer.starting = True
        for i in range(2):
            response.record({"kind": "incident", "sev": "low", "n": i})
        self.k.signer.starting = False                  # el gate ya sella; el guardián se para antes de su vuelta
        self.assertEqual(logchain.leave_queue(self.path), 0)
        got = self.incidents()
        self.assertEqual([x.get("n") for x in got], [-1, 0, 1])
        self.assertTrue(all(set(x.get(logchain.FIELD) or {}) != {"error"} for x in got))

    def test_the_guardian_writes_what_waits_when_it_exits(self):
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8", newline="\n") as f:
            src = f.read()
        self.assertIn("atexit.register(lambda: _quietly(lambda: _logchain.leave_queue(response._incidents_path()), 0))",
                      src)

    def test_outside_the_service_a_line_does_not_wait(self):
        self.k = None
        with mock.patch.object(config, "_degrade", [False]):
            response.record({"kind": "incident", "sev": "low", "n": 9})
        last = self.lines()[-1]
        self.assertEqual((last.get("n"), set(last.get(logchain.FIELD) or {})), (9, {"error"}))


class TheSetListsTheKeys(_Signed):
    def test_the_signing_keys_go_beside_the_secrets(self):
        for name in gatesign.KEY_FILES:
            (Path(os.environ["ARX_STATE_DIR"]) / name).write_bytes(b"x")
        with mock.patch("arx.modules.bpflsm.file_generation", lambda fd: 7), \
                mock.patch("arx.modules.bpflsm.kernel_dev_of", lambda fd, dev: dev):
            got = self.k._keys_guard()
            self.assertEqual(len(got), len(gatesign.KEY_FILES))
            self.assertTrue(got <= self.k._extra_guard())
            calls = []
            self.k.sec = mock.Mock(files=set(), set_files=lambda f, gen=None: calls.append(set(f)) or True,
                                   generation=lambda: 0)
            self.k.totp_inode = None
            with mock.patch.object(selfprotect.Keeper, "_registered", lambda s: True):
                self.k._sync_extra()
        self.assertTrue(calls and got <= calls[0])

    def test_without_the_secrets_file_the_set_still_lists_the_keys(self):
        for name in gatesign.KEY_FILES:
            (Path(os.environ["ARX_STATE_DIR"]) / name).write_bytes(b"x")

        class Set:
            schema, unheld, files, path, pinned = bpflsm.SET_SCHEMA, {}, set(), "/sys/fs/bpf/arx-sec-9", True

            def __init__(self):
                self.calls = []

            def set_who(self, who):
                pass

            def generation(self):
                return 0

            def set_files(self, files, gen=None):
                self.calls.append(set(files))
                self.files = set(files)
                return True
        self.k.sec, self.k.totp_inode, self.k.totp_wait = Set(), None, False
        with mock.patch("arx.modules.bpflsm.file_generation", lambda fd: 7), \
                mock.patch("arx.modules.bpflsm.kernel_dev_of", lambda fd, dev: dev), \
                mock.patch.object(selfprotect.Keeper, "_registered", lambda s: True), \
                mock.patch.object(selfprotect.Keeper, "_kernel_record", lambda s: None):
            self.k._sync_secrets()
        self.assertTrue(self.k.sec.calls and self.k._keys_guard() <= self.k.sec.calls[-1])

    def test_a_denied_open_of_a_signing_key_says_which_key(self):
        path = Path(os.environ["ARX_STATE_DIR"]) / "node.key"
        path.write_bytes(b"x")
        e = {"at": time.time(), "action": "self_denied", "sender": 4321, "comm": "cat", "exe": "/usr/bin/cat",
             "uid": 0, "sig": 253, "n": 1, "target": os.stat(path).st_ino}
        got = selfprotect.findings([e])
        self.assertEqual([f["sev"] for f in got], ["crit"])
        self.assertIn("node.key", got[0]["detail"])
        other = selfprotect.findings([{**e, "target": 1}])
        self.assertNotIn("node.key", other[0]["detail"])

    def test_while_it_waits_for_its_set_the_gate_makes_no_new_key(self):
        self.k.sec, self.k.sec_state = None, "waiting"
        self.k.signer.cache.clear()
        with self.assertRaises(gatesign.Waiting):
            self.k.signer.seed(gatesign.WITNESS)
        self.assertFalse((Path(os.environ["ARX_STATE_DIR"]) / "witness.key").exists())
        self.pid = GUARD
        self.assertEqual(self.ask({"op": "lc_genesis"})["why"], "waiting")
        self.assertEqual(self.ask({"op": "lc_sign_start", "ep": 1})["why"], "waiting")
        self.assertFalse((Path(os.environ["ARX_STATE_DIR"]) / "logchain.key").exists())
        self.k.sec_state = "off"                      # sin conjunto que esperar (protección apagada, sin LSM bpf)
        self.assertEqual(len(self.k.signer.seed(gatesign.WITNESS)), 32)

    def test_a_starting_gate_opens_no_key_file_until_its_first_turn_or_its_set(self):
        state = Path(os.environ["ARX_STATE_DIR"])
        self.pid = GUARD
        logchain.append(state / "incidents.jsonl", {"kind": "incident", "sev": "low"})
        for name in (gatesign.WITNESS, gatesign.NODE):
            self.k.signer.seed(name)
        node = self.k.signer.cache[gatesign.NODE]
        self.k.signer.close()
        opened, real_open = [], os.open

        def watch(path, *a, **kw):
            if os.path.basename(str(path)) in gatesign.KEY_FILES:
                opened.append(os.path.basename(str(path)))
            return real_open(path, *a, **kw)
        self.k.signer = gatesign.Signer(self.k, starting=True)    # recién arrancado: aún sin su primer repaso
        self.k.sec, self.k.sec_state = None, "off"
        self.k.signer.cache[gatesign.NODE] = node               # una que tuviera en memoria y desaparece
        (state / "node.key").unlink()
        with mock.patch.object(os, "open", watch):
            for req in ({"op": "sign_keys"}, {"op": "lc_state"}, {"op": "lc_sign_start", "ep": 1},
                        {"op": "lc_check", "data": {"bodies": []}}):
                self.assertEqual(self.ask(req).get("why"), "waiting", req)
            self.k.signer.tick()                                # ni repone ni mira temporales
            self.k.sec_state = "waiting"                        # su primer repaso: el conjunto se lo pasarán
            self.k.signer.note_held()
            self.assertEqual(self.ask({"op": "sign_keys"}).get("why"), "waiting")
            self.k.signer.tick()
        self.assertEqual(opened, [])
        self.assertFalse((state / "node.key").exists())
        self.k.sec_state = "off"                                # sin conjunto que esperar (protección apagada)
        self.assertTrue(self.ask({"op": "sign_keys"})["ok"])
        self.assertTrue(self.ask({"op": "lc_state"})["ok"])

    def test_what_is_computed_by_path_goes_to_the_set_with_its_generation(self):
        """Every update of the pinned set computed outside its lock (by path) carries the generation read before; only
        the reviewed ones do not: the purge with a permit empties it (the gate's last act), a test set without
        generation (keyfiles), and the registered processes (set_who: it only removes what it added itself, or adds the
        verified guardian to the set that replaces the one it was registered in)."""
        import ast
        src = Path(gatesign.__file__).resolve().parent.parent
        reviewed = {("modules/selfprotect.py", "set_files", "set()"),
                    ("modules/keyfiles.py", "set_files", "{f for f in sec.files if (f[0], f[1]) != (key[0], key[1])}"),
                    ("modules/selfprotect.py", "set_who", "want"), ("modules/selfprotect.py", "set_who", "keep | {guard}"),
                    ("modules/selfprotect.py", "set_who", "set(new.who) | guard")}
        found = []
        for p in sorted(src.rglob("*.py")):
            rel = str(p.relative_to(src))
            if rel == "modules/bpflsm.py":
                continue
            with open(p, encoding="utf-8", newline="\n") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
                        n.func.attr in ("set_files", "set_who") and n.args:
                    if any(k.arg == "gen" for k in n.keywords):
                        continue
                    hit = (rel, n.func.attr, ast.unparse(n.args[0]))
                    if hit not in reviewed and not (rel == "modules/selfprotect.py" and hit[2] == "compute()"):
                        found.append(hit)
        self.assertEqual(found, [])

    def test_only_keyfiles_lets_a_held_key_file_go(self):
        """A hold or a key file leaves the set only through keyfiles (identity, descriptor closed, then out): nowhere
        else in Arx is release_file or settle_file called."""
        import ast
        src = Path(gatesign.__file__).resolve().parent.parent
        found = []
        for p in sorted(src.rglob("*.py")):
            with open(p, encoding="utf-8", newline="\n") as f:
                tree = ast.parse(f.read())
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
                        n.func.attr in ("release_file", "settle_file"):
                    found.append(str(p.relative_to(src)))
        self.assertEqual(sorted(set(found)), ["modules/keyfiles.py"])

    def test_the_gate_starts_its_signer_as_starting(self):
        import ast
        from arx.modules import gate
        with open(gate.__file__, encoding="utf-8", newline="\n") as f:
            tree = ast.parse(f.read())
        made = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                and n.func.attr == "Signer"]
        self.assertGreaterEqual(len(made), 2)
        for call in made:
            self.assertIn(("starting", True), [(k.arg, getattr(k.value, "value", None)) for k in call.keywords])

    def test_walkers_of_the_state_leave_them_alone(self):
        for name in gatesign.KEY_FILES:
            self.assertTrue(statefile._guarded_name(name), name)
            self.assertTrue(statefile.lookup(name).kernel_guarded, name)


class WhatTheWitnessSaw(_Signed):
    def setUp(self):
        super().setUp()
        self.base = Path(self.tmp) / "w"
        self.alerts = []
        self.w = ws.Witness(self.base, notify_fn=self.alerts.append, quiet=True)
        for p in (mock.patch.object(ws, "pin_of", lambda cert: "cd" * 32),
                  mock.patch.object(witness, "post", self.route)):
            p.start()
            self.addCleanup(p.stop)

    def route(self, url, pin, path, obj, timeout=10):
        obj = json.loads(json.dumps(obj))
        status, out = (self.w.pair(obj, "192.0.2.1") if path == "/v1/pair" else self.w.beat(obj))
        return {**out, "_status": status, "ok": out.get("ok", status == 200)}

    def stopped(self, why, **add):
        sec = self.k.signer.seed(gatesign.WITNESS)
        pub = ed25519.public_key(sec).hex()
        p = {**self.beat(pid=STOP, source="stop", state="stopped", why=why), "hseq": 7, **add}
        return {"agent": witness.agent_id(pub), "sealed": consensus.seal(p, sec)}

    def paired(self):
        self.pid = CLI
        self.grant("configure", "witness add")
        r = witness.pair("https://w.example:8445", "cd" * 32, ws.new_code(self.base), wkey=ws.sign_public(self.base))
        self.assertTrue(r["ok"], r)
        return r

    def test_a_removal_the_gate_vouches_for_is_not_critical(self):
        r = self.paired()
        a = self.w.agents[r["agent"]]
        a["last"] = {"pid": GUARD, "started": 1.0, "state": "running"}
        rem = {"what": "remove", "who": "mperez", "used_at": 1.0, "boot_id": BOOT}
        self.assertEqual(self.w.beat(self.stopped("uninstall", signer="gate", removed=rem))[0], 200)
        self.assertTrue(self.w.agents[r["agent"]]["removed"]["permit"])
        self.assertNotIn("SIN permiso", " ".join(self.alerts))

    def sevs(self):
        out = []
        for raw in (self.base / "events.jsonl").read_bytes().split(b"\n"):
            if raw:
                e = json.loads(raw)
                out.append((e.get("sev"), e.get("text")))
        return out

    def test_a_removal_is_vouched_for_only_by_a_beat_its_gate_signed(self):
        r = self.paired()
        rem = {"what": "remove", "who": "mperez", "used_at": 1.0, "boot_id": BOOT}
        self.w.beat(self.stopped("uninstall", removed=rem))          # sin «signer: gate»
        self.assertNotIn("removed", self.w.agents[r["agent"]])
        self.assertNotIn("mperez", " ".join(t for _s, t in self.sevs()))

    def test_a_removal_its_gate_did_not_vouch_for_is_critical(self):
        r = self.paired()
        self.w.beat(self.stopped("uninstall", signer="gate"))
        self.assertFalse(self.w.agents[r["agent"]]["removed"]["permit"])
        self.assertTrue(any(sev == "crit" and "sin permiso" in t.lower() for sev, t in self.sevs()), self.sevs())

    def test_a_removal_with_a_permit_is_not_critical_and_says_who(self):
        self.paired()
        rem = {"what": "remove", "who": "mperez", "used_at": 1.0, "boot_id": BOOT}
        self.w.beat(self.stopped("uninstall", signer="gate", removed=rem))
        last = self.sevs()[-1]
        self.assertEqual(last[0], "med")
        self.assertIn("mperez", last[1])

    def test_the_copy_of_a_server_whose_gate_signs_waits_for_its_guardian(self):
        r = self.paired()
        self.assertNotIn("gate_signed", self.w.agents[r["agent"]])
        self.w.beat(self.stopped("restart", signer="gate"))
        a = self.w.agents[r["agent"]]
        self.assertIs(a.get("gate_signed"), True)
        self.pid = GUARD
        path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"
        logchain.append(path, {"kind": "incident", "sev": "low"})
        a["chain"] = {"anchor": logchain.anchor(), **logchain.anchor()}
        logchain.append(path, {"kind": "incident", "sev": "low"})
        logchain.append_unsealed(path, {"kind": "account_authorized", "sev": "info"}, "cli")
        self.w._copy_path(a["id"]).write_bytes(path.read_bytes())
        rep = self.w.verify_copy(a["id"])
        self.assertTrue(rep["ok"], rep["problems"])
        self.assertEqual(rep["waiting"], 1)
        a.pop("gate_signed")
        self.assertFalse(self.w.verify_copy(a["id"])["ok"])

    def test_pairing_again_the_witness_signs_what_it_saw(self):
        r = self.paired()
        self.w.agents[r["agent"]].update(status="uninstalled", removed={"permit": True, "who": "mperez",
                                                                         "at": "2026-12-20T00:00:00+00:00"})
        self.k.signer.cache.clear()
        for name in ("witness.key", "node.key"):
            (Path(os.environ["ARX_STATE_DIR"]) / name).unlink()   # una instalación nueva: llaves nuevas
        gatesign._PUBS.clear()
        self.k.auth_seal = "previous"
        again = self.paired()
        self.assertEqual((again.get("seen") or {}).get("verdict"), "reinstalled")
        self.assertTrue(again["seen"]["checked"])
        self.assertEqual(self.k.auth_seal, "reinstalled")
        self.assertIn("self_state_reinstalled", self.events())

    def test_the_gate_checks_what_the_witness_signed(self):
        self.pid = CLI
        self.grant("configure", "witness add")
        pub = ed25519.public_key(self.k.signer.seed(gatesign.WITNESS)).hex()
        seen = {"status": "uninstalled", "permit": True}
        st = {"ctx": gatesign.SEEN_CTX, "code": "AB", "pub": pub, "pin": "cd" * 32, "host": "h", "seen": seen}
        good = ed25519.sign(ws.sign_key(self.base), gatesign.seen_statement("AB", pub, "cd" * 32, "h", seen)).hex()
        req = {"op": "sign_seen", "pin": "cd" * 32, "sig": good, "statement": st, **gatesign._AUTH}
        self.k.auth_seal = "previous"
        self.assertEqual(self.ask(req)["why"], "unpaired")       # sin la llave que guardó el gate al emparejar
        self.k.signer._anchor_witness("cd" * 32, ws.sign_public(self.base))
        self.k.signer._anchor_witness("ef" * 32, ws.sign_public(self.base))
        self.assertEqual(self.ask({**req, "wkey": "00" * 32})["verdict"], "reinstalled")   # la de la petición no cuenta
        self.k.auth_seal = "previous"
        self.assertEqual(self.ask({**req, "pin": "ef" * 32})["why"], "bound")
        self.assertEqual(self.ask({**req, "sig": "00" * 64})["why"], "sig")
        self.assertEqual(self.ask({**req, "statement": {**st, "pub": "ab" * 32}})["why"], "bound")
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertEqual(self.ask(req)["verdict"], "reinstalled")
        self.assertEqual(self.ask({k: v for k, v in req.items() if k not in ("grant", "word")})["why"], "who")

    def test_only_a_previous_installation_removed_with_a_permit_becomes_a_reinstall(self):
        self.k.auth_seal = "previous"
        self.assertEqual(self.k.witness_saw({"status": "uninstalled", "permit": False}), "previous")
        self.assertEqual(self.k.witness_saw({"status": "stopped", "permit": True}), "previous")
        self.k.auth_seal = "ok"
        self.assertEqual(self.k.witness_saw({"status": "uninstalled", "permit": True}), "ok")
        self.k.auth_seal = "previous"
        self.assertEqual(self.k.witness_saw({"status": "uninstalled", "permit": True}), "reinstalled")


class TheCliAsksForThePermission(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        (self.d / "s").mkdir()
        (self.d / "c").mkdir()
        config.save_config({"witness": {"targets": [{"url": "https://w.example:8445", "pin": "ab" * 32}]}})
        self.asked = []
        p = mock.patch("arx.accounts.authorize_creds", lambda perm, action, **kw: self.asked.append((perm, action)))
        p.start()
        self.addCleanup(p.stop)

    def run_cli(self, *argv):
        import argparse
        parser = argparse.ArgumentParser()
        wcli.register(parser.add_subparsers(dest="cmd"))
        args = parser.parse_args(list(argv))
        with mock.patch.object(witness, "pair", side_effect=AssertionError("paired")), \
                mock.patch.object(witness, "beat_once", side_effect=AssertionError("beat")), \
                mock.patch("sys.stdout"):
            return wcli.run(args) if argv[0] == "witness" else wcli.run_log(args)

    def test_each_signing_command_asks_for_its_permission(self):
        self.assertEqual(self.run_cli("witness", "add", "https://w.example:8445", "--pin", "ab" * 32,
                                      "--code-stdin"), 1)
        self.assertEqual(self.run_cli("witness", "test"), 1)
        self.assertEqual(self.run_cli("log", "anchor"), 1)
        self.assertEqual(self.asked, [("configure", "witness add"), ("maintain", "witness test"),
                                      ("configure", "log anchor")])

    def test_a_sync_now_with_the_keys_in_the_gate_asks_for_configure(self):
        with mock.patch.object(gatesign, "_HELD", [True]), mock.patch.object(os, "geteuid", lambda: 0), \
                mock.patch.object(peers, "participate", side_effect=AssertionError("synced")), \
                mock.patch("sys.stdout"):
            self.assertEqual(peers.cli(["sync"]), 1)
        self.assertEqual(self.asked, [("configure", "network sync")])


class TheStopOfTheUnit(unittest.TestCase):
    """verified_stop_post: the ExecStopPost of Arx in a stop of arx.service, asked to systemd at that moment."""

    OLD = "{ path=/usr/bin/env ; argv[]=/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz service stopped ; ignore_errors=no ; }"
    START = "{ path=/usr/bin/env ; argv[]=/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz guard ; ignore_errors=no ; }"
    ARGV = ["/usr/bin/python3", "-I", "-S", "/usr/lib/arx/arx.pyz", "service", "stopped"]

    def check(self, props=None, exe="/usr/bin/python3", argv=None, alive=True, cgroup=True, runs=None, unit=()):
        with mock.patch.object(arxprog, "programs", lambda: frozenset({("/usr/lib/arx/arx.pyz",)})):
            own, = selfprotect.own_exec_forms("arx.service", {"ExecStart": self.START})["ExecStopPost"]   # la que escribe Arx
        shown = {"ControlPID": "4321", "SubState": "stop-post", "DropInPaths": "",
                 "ExecStopPost": "{ path=/bin/sh ; argv[]=%s ; ignore_errors=yes ; }" % own,
                 "ExecStart": self.START,
                 **(props or {})}
        def show_many(units, props, path=None):          # como systemd: solo lo que se le pide
            return {"arx.service": {k: v for k, v in shown.items() if k in props}}
        with mock.patch("arx.sdbus.show_many", show_many), \
                mock.patch.object(selfprotect, "_proc_cgroup", lambda pid: "/system.slice/arx.service" if cgroup
                                  else "/user.slice"), \
                mock.patch.object(selfprotect, "_unit_cgroup", lambda unit, root=None: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: "/system.slice/arx.service"), \
                mock.patch.object(selfprotect, "_exe_argv", lambda pid: (exe, argv or self.ARGV)), \
                mock.patch.object(arxprog, "programs", lambda: frozenset({("/usr/lib/arx/arx.pyz",)})), \
                mock.patch.object(arxprog, "why_not", lambda pid, **kw: runs), \
                mock.patch.object(selfprotect, "_read_unit_code", lambda _u, shown: list(unit)), \
                mock.patch.object(selfprotect, "_pid_still", lambda pid, fd: alive):
            return selfprotect.verified_stop_post(4321, 9)

    def test_only_arx_in_the_stop_post_of_its_own_unit(self):
        self.assertTrue(self.check())
        self.assertFalse(self.check({"ControlPID": "4322"}))
        self.assertFalse(self.check({"SubState": "reload"}))
        self.assertFalse(self.check({"SubState": "running"}))
        self.assertFalse(self.check({"DropInPaths": "/etc/systemd/system/arx.service.d/zz.conf"}))
        self.assertFalse(self.check({"ExecReload": "{ path=/bin/sh ; argv[]=/bin/sh -c x ; }"}))
        self.assertFalse(self.check({"ExecStopPost": "{ path=/bin/sh ; argv[]=/bin/sh -c x ; }"}))
        self.assertFalse(self.check({"ExecStopPost": self.OLD}))   # ya no la escribe Arx
        self.assertFalse(self.check({"ExecStopPost": ""}))         # una unidad sin ExecStopPost: no hay a quién
        self.assertFalse(self.check({"ExecStopPost": "  "}))
        self.assertFalse(self.check(argv=["/usr/bin/python3", "/usr/lib/arx/arx.pyz", "service", "down"]))
        self.assertFalse(self.check(exe="/usr/bin/perl"))
        self.assertFalse(self.check(argv=["/usr/bin/python3", "/srv/arx.pyz", "service", "stopped"]))
        self.assertFalse(self.check({"ExecStart": "{ path=/bin/sh ; argv[]=/bin/sh -c x ; }"}))
        self.assertFalse(self.check(runs="interpreter: /srv/python3"))      # la misma identidad que se pide al guardián
        self.assertFalse(self.check(runs=arxprog.PENDING))
        self.assertFalse(self.check(unit=["User= (/etc/systemd/system/service.d/x.conf)"]))
        self.assertFalse(self.check(alive=False))
        self.assertFalse(self.check(cgroup=False))


class TheGateVouchesForTheReason(_Signed):
    def stop(self, why, **extra):
        return self.sign(self.beat(pid=STOP, source="stop", state="stopped", why=why, **extra), pid=STOP)

    def test_what_it_sees_itself(self):
        with mock.patch.object(selfprotect, "shutting_down", lambda run=None: False), \
                mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: []), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": False):
            for why in ("shutdown", "upgrade", "memory", "restart", "pause", "uninstall", "killed"):
                self.assertIs(self.stop(why)["add"]["vouched"], False, why)
            self.k.shutdown = True
            self.assertIs(self.stop("shutdown")["add"]["vouched"], True)
            self.k.package_stop_until = time.monotonic() + 60
            self.assertIs(self.stop("upgrade")["add"]["vouched"], True)
            self.k.mem_confirmed_at = time.monotonic()
            self.assertIs(self.stop("memory")["add"]["vouched"], True)
        with mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: [("arx.service", "restart")]):
            self.assertIs(self.stop("restart")["add"]["vouched"], False)   # el guardián no se para por él
            self.k.unlocked_until = time.time() + 300
            self.assertIs(self.stop("restart")["add"]["vouched"], True)
            self.k.unlocked_until = 0
            self.k.cfg = {**(self.k.cfg or {}), "protect": {"enabled": False}}
            self.assertIs(self.stop("restart")["add"]["vouched"], True)
        with mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: []):
            self.assertIs(self.stop("restart")["add"]["vouched"], False)

    def test_a_memory_restart_is_one_that_was_confirmed(self):
        for now, confirmed, vouched in ((30.0, 0.0, False), (30.0, 20.0, True), (9000.0, 0.0, False), (9000.0, 8000.0, False)):
            self.k.mem_confirmed_at = confirmed
            with mock.patch.object(time, "monotonic", lambda n=now: n):
                self.assertIs(self.stop("memory")["add"]["vouched"], vouched, (now, confirmed))

    def test_an_upgrade_is_the_one_the_guardian_announced(self):
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.cfg = {"protect": {"enabled": False}}
            self.assertIs(self.stop("upgrade")["add"]["vouched"], True)
            self.k.cfg = {"protect": {"enabled": True}}
            self.assertIs(self.stop("upgrade")["add"]["vouched"], False)
            self.k.unlocked_until = time.time() + 300
            self.assertIs(self.stop("upgrade")["add"]["vouched"], True)
            self.k.unlocked_until = 0
            self.k.package_stop_until = time.monotonic() + 60
            self.assertIs(self.stop("upgrade")["add"]["vouched"], True)
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": False):
            self.k.package_stop_until = 0.0
            self.k.cfg = {"protect": {"enabled": False}}
            self.assertIs(self.stop("upgrade")["add"]["vouched"], False)

    def test_a_pause_that_already_ended_is_not_vouched_for(self):
        pause = {"since": time.time() - 900, "until": time.time() - 1, "reason": "x"}
        self.k.signer._remember_pause({"since": pause["since"], "until": pause["until"]})
        self.assertIs(self.stop("pause", pause=pause)["add"]["vouched"], False)

    def test_a_restart_job_of_another_unit_is_not_arxs(self):
        self.k.cfg = {**(self.k.cfg or {}), "protect": {"enabled": False}}
        with mock.patch.object(selfprotect, "systemd_jobs", lambda run=None, fresh=False: [("nginx.service", "restart")]):
            self.assertIs(self.stop("restart")["add"]["vouched"], False)

    def test_a_memory_restart_the_gate_confirmed_is_vouched_for(self):
        self.k.mem_restart = {"nonce": "n1", "invocation": "inv", "at": time.monotonic()}
        with mock.patch.object(selfprotect, "_stop_post_of_guard", lambda pid: True), \
                mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": False):
            self.assertTrue(self.k._memory_restart_check({"nonce": "n1", "invocation": "inv"}, pid=STOP)["confirmed"])
            self.assertIs(self.stop("memory")["add"]["vouched"], True)

    def test_a_pause_another_command_carried_is_not_vouched_for(self):
        pause = {"since": time.time() - 5, "until": time.time() + 600, "reason": "x"}
        self.pid = CLI
        self.grant("maintain", "witness test")
        self.assertTrue(self.sign(self.beat(pid=CLI, source="cli", pause=pause), pid=CLI)["ok"])
        self.assertIs(self.stop("pause", pause=pause)["add"]["vouched"], False)

    def test_the_pause_it_signed(self):
        pause = {"since": time.time() - 5, "until": time.time() + 600, "reason": "x"}
        self.pid = CLI
        self.grant("maintain", "witness pause")
        self.assertTrue(self.sign(self.beat(pid=CLI, source="cli", pause=pause), pid=CLI)["ok"])
        self.assertIs(self.stop("pause", pause=pause)["add"]["vouched"], True)
        other = {**pause, "since": pause["since"] - 100}
        self.assertIs(self.stop("pause", pause=other)["add"]["vouched"], False)

    def test_the_witness_takes_a_reason_not_vouched_for_as_unplanned(self):
        base = Path(self.tmp) / "w2"
        w = ws.Witness(base, notify_fn=lambda t: None, quiet=True)
        pub = self.k.signer.pub(gatesign.WITNESS)
        aid = witness.agent_id(pub)
        w.agents[aid] = {"id": aid, "pub": pub, "host": "h", "chain": {}, "hseq": 0, "alerted": {}, "last": {},
                         "status": "ok", "copy_lines": 0}
        sec = self.k.signer.seed(gatesign.WITNESS)
        b = {**self.beat(pid=STOP, source="stop", state="stopped", why="shutdown"), "agent": aid, "hseq": 1,
             "signer": "gate", "vouched": False}
        w.beat({"agent": aid, "sealed": consensus.seal(b, sec)})
        self.assertEqual(w.agents[aid]["expect"]["why"], "unplanned")
        self.assertIn('"crit"', (base / "events.jsonl").read_text(encoding="utf-8"))
        b2 = {**b, "hseq": 2, "pid": STOP + 1, "vouched": True}
        w.beat({"agent": aid, "sealed": consensus.seal(b2, sec)})
        self.assertEqual(w.agents[aid]["expect"]["why"], "shutdown")
        b3 = {k: v for k, v in b.items() if k != "vouched"}       # firmado por el gate y sin decir que lo avala
        b3.update(hseq=3, pid=STOP + 2)
        w.beat({"agent": aid, "sealed": consensus.seal(b3, sec)})
        self.assertEqual(w.agents[aid]["expect"]["why"], "unplanned")


class ANewKeyGoesToTheSetFirst(_Signed):
    def test_the_empty_file_is_listed_before_the_key_is_written(self):
        added = []
        self.k.sec = mock.Mock(files=set())
        state = Path(os.environ["ARX_STATE_DIR"])
        self.k.sec.add_file = lambda d, i, g=0: added.append(
            (i, [p.stat().st_size for p in state.glob(".node.key.*.tmp") if p.stat().st_ino == i]))
        self.k.signer.cache.clear()
        with mock.patch("arx.modules.bpflsm.file_generation", lambda fd: 3), \
                mock.patch("arx.modules.bpflsm.kernel_dev_of", lambda fd, dev: dev):
            self.k.signer.seed(gatesign.NODE)
        self.assertEqual([size for _i, size in added], [[0]])

    def test_a_set_that_refuses_it_leaves_no_key(self):
        def refuse(*a):
            raise OSError(1, "no")
        self.k.sec = mock.Mock(add_file=refuse, files=set())
        self.k.signer.cache.clear()
        with mock.patch("arx.modules.bpflsm.file_generation", lambda fd: 3), \
                mock.patch("arx.modules.bpflsm.kernel_dev_of", lambda fd, dev: dev):
            r = self.k.signer.answer("sign_keys", {}, None)
        self.assertFalse(r["ok"])
        self.assertEqual([n for n in os.listdir(os.environ["ARX_STATE_DIR"]) if "witness.key" in n or "node.key" in n],
                         [])

    def test_a_key_that_disappears_comes_back_from_memory_and_is_said(self):
        self.pid = GUARD
        path = Path(os.environ["ARX_STATE_DIR"])
        logchain.append(path / "incidents.jsonl", {"kind": "incident", "sev": "low"})
        seed = self.k.signer.seed(gatesign.WITNESS)
        log = (path / "logchain.key").read_bytes()
        (path / "witness.key").unlink()
        (path / "logchain.key").unlink()
        self.k.signer.tick()
        self.assertEqual(bytes.fromhex((path / "witness.key").read_text(encoding="ascii").strip()), seed)
        self.assertEqual((path / "logchain.key").read_bytes(), log)
        self.assertEqual([e.get("key") for e in self.k.events if e["action"] == "self_key_restored"],
                         ["witness.key", "logchain.key"])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_key_restored"])
        self.assertEqual({f["sev"] for f in found}, {"crit"})


class TheLogKeyTheGateWrote(_Signed):
    """What the gate takes as the log key it made is the file it wrote, not whatever is at the path afterwards; no key
    is replaced while its state waits to be checked, nor while it waits for its set."""

    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.state = Path(os.environ["ARX_STATE_DIR"])
        logchain.append(self.state / "incidents.jsonl", {"kind": "incident", "sev": "low"})
        self.key = self.state / "logchain.key"

    def rekey(self):
        return self.ask({"op": "lc_rekey", "data": {"ep": logchain._read_key_file()[0]}})

    def test_a_file_put_at_its_path_after_the_gate_wrote_is_not_taken_as_its_key(self):
        theirs = self.state / "theirs"
        theirs.write_bytes(self.key.read_bytes())
        real = logchain.os.rename

        def rename(a, b, **kw):
            real(a, b, **kw)
            if str(b) == str(self.key):
                os.replace(theirs, self.key)                # el suyo, en ese hueco
        with mock.patch.object(logchain.os, "rename", rename):
            r = self.rekey()
        self.assertEqual((r.get("ok"), r.get("why")), (False, "replaced"))
        self.assertIn("self_key_replaced", [e["action"] for e in self.k.events])
        rec = (self.k.auth.get("keys") or {}).get("lc")
        st = os.stat(self.key)
        self.assertNotEqual(rec, [st.st_dev, st.st_ino])
        self.assertTrue(self.k.signer.lc_rekey_wanted())

    def test_the_key_it_wrote_is_taken(self):
        self.assertTrue(self.rekey()["ok"])
        st = os.stat(self.key)
        self.assertEqual(self.k.auth["keys"]["lc"], [st.st_dev, st.st_ino])
        self.assertFalse(self.k.signer.lc_rekey_wanted())

    def test_while_the_state_waits_a_key_this_gate_did_not_write_is_replaced_once(self):
        """El TPM sin contestar y una llave que se puso con el gate parado: se sustituye una vez, sin bucle."""
        theirs = self.state / "theirs"
        theirs.write_bytes(self.key.read_bytes())
        os.replace(theirs, self.key)                         # con el gate parado
        self.k.signer.close()
        self.k.signer = gatesign.Signer(self.k)              # el gate de este arranque no la escribió
        st = os.stat(self.key)
        self.k.auth.setdefault("keys", {})["lc"] = [st.st_dev, st.st_ino]   # lo que dijera el estado, sin comprobar
        self.k._auth_recheck = {"pending": True}
        self.addCleanup(setattr, self.k, "_auth_recheck", None)
        self.assertTrue(self.k.signer.lc_rekey_wanted())
        ep = logchain._read_key_file()[0]
        self.assertTrue(logchain.gate_op("lc_evolve", {"ep": ep, "head": "h"})["ok"])   # en su sitio: sigue sin ser suya
        self.assertTrue(self.k.signer.lc_rekey_wanted())
        self.assertTrue(self.rekey()["ok"])
        self.assertFalse(self.k.signer.lc_rekey_wanted())

    def test_no_key_is_replaced_while_the_gate_waits_for_its_set(self):
        with mock.patch.object(gatesign.Signer, "waiting_for_set", lambda s: True):
            r = self.rekey()
        self.assertEqual((r.get("ok"), r.get("why")), (False, "waiting"))

    def test_a_new_chain_writes_new_files_for_both_keys(self):
        fds = [os.open(self.key, os.O_RDONLY), os.open(self.state / "logchain.sign", os.O_RDONLY)]
        for fd in fds:
            self.addCleanup(os.close, fd)
        before = [os.pread(fd, 128, 0) for fd in fds]
        self.assertTrue(logchain.gate_op("lc_genesis", {})["ok"])
        for fd, path, old in zip(fds, (self.key, self.state / "logchain.sign"), before):
            self.assertEqual(set(os.pread(fd, 128, 0)), {0})          # el de antes, a ceros: lo nuevo, en otro
            self.assertNotEqual(path.read_bytes(), old)

    def test_a_chain_started_here_writes_new_files_too(self):
        gatesign._HELD[0] = False
        fd = os.open(self.key, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        before = os.pread(fd, 128, 0)
        logchain._fresh_keys()
        self.assertNotEqual(self.key.read_bytes(), before)
        self.assertNotEqual(os.pread(fd, 128, 0), self.key.read_bytes())   # lo nuevo no llega al de antes


class WhatOnlyTheGuardianMoves(_Signed):
    """With the keys in the gate, only the guardian moves them; another process of Arx only writes, unsealed when it
    cannot seal, and what it writes unsealed is not the guardian's to check."""

    def setUp(self):
        super().setUp()
        self.state = Path(os.environ["ARX_STATE_DIR"])
        self.path = self.state / "incidents.jsonl"
        self.addCleanup(logchain._own_unsealed.clear)
        logchain._own_unsealed.clear()

    def test_outside_the_guardian_the_keys_do_not_move(self):
        self.assertTrue(logchain._may_move_keys())
        asked = []
        real = gatesign.ask
        with mock.patch.object(config, "_degrade", [False]), \
                mock.patch.object(gatesign, "ask", lambda op, *a, **k: asked.append(op) or real(op, *a, **k)):
            self.assertFalse(logchain._may_move_keys())
            with self.assertRaises(gatesign.Unavailable) as cm:
                logchain.append(self.path, {"kind": "incident", "sev": "low"})   # una cadena la empieza el guardián
        self.assertEqual(cm.exception.why, "genesis")
        self.assertNotIn("lc_genesis", asked)

    def test_outside_the_guardian_what_it_writes_unsealed_is_not_its_own(self):
        self.pid = GUARD
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        with mock.patch.object(config, "_degrade", [False]):
            logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high"}, "cli")
        self.assertEqual(logchain._own_unsealed, [])

    def test_the_order_of_what_it_wrote_counts(self):
        self.assertTrue(logchain._is_subsequence([b"a", b"b"], [b"a", b"x", b"b"]))
        self.assertFalse(logchain._is_subsequence([b"a", b"b"], [b"b", b"a"]))

    def test_outside_the_guardian_the_epoch_does_not_move_even_when_it_is_due(self):
        self.pid = GUARD
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        asked = []
        real = gatesign.ask

        def ask(op, *a, **k):
            asked.append(op)
            return real(op, *a, **k)
        st = logchain._load_state()
        st["ep_at"] = 0
        logchain._save_state(st)
        with mock.patch.object(config, "_degrade", [False]), mock.patch.object(gatesign, "ask", ask), \
                mock.patch.object(gatesign.Signer, "lc_rekey_wanted", lambda s: True):
            logchain.append(self.path, {"kind": "incident", "sev": "low"})
        self.assertFalse({"lc_evolve", "lc_rekey", "lc_cert"} & set(asked), asked)


class AKeyThatReplacesAnotherGoesToANewFile(_Signed):
    """Replacing the log key (another chain, lc_rekey) and putting back one that disappeared write a new file; only the
    normal step of the epoch writes in place, and only into a file the pinned set keeps."""

    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.state = Path(os.environ["ARX_STATE_DIR"])
        logchain.append(self.state / "incidents.jsonl", {"kind": "incident", "sev": "low"})
        self.key = self.state / "logchain.key"

    def _set(self, files=()):
        sec = mock.Mock(files=set(files))
        sec.lists = lambda d, i: any((f[0], f[1]) == (d, i) for f in sec.files)

        def set_files(fs, gen=None):
            sec.files = set(fs)
            return True
        sec.set_files = set_files
        sec.generation = lambda: 0
        sec.add_file = lambda d, i, g=0: set_files(sec.files | {(d, i, g)})
        self.k.sec = sec
        for p in (mock.patch("arx.modules.bpflsm.file_generation", lambda fd: 0),
                  mock.patch("arx.modules.bpflsm.kernel_dev_of", lambda fd, dev: dev)):
            p.start()
            self.addCleanup(p.stop)
        return sec

    def _ident(self, path):
        st = os.stat(path)
        return (st.st_dev, st.st_ino, 0)

    def test_the_replaced_key_is_a_new_file_and_the_old_one_is_wiped_and_released(self):
        sec = self._set()
        sec.files = {self._ident(self.key)}
        old_ident = self._ident(self.key)
        fd = os.open(self.key, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        ep = logchain._read_key_file()[0]
        self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        self.assertNotEqual(os.fstat(fd).st_ino, os.stat(self.key).st_ino)
        self.assertEqual(set(os.pread(fd, 4096, 0)), {0})                  # lo de antes, a ceros
        self.assertEqual(logchain._read_key_file()[0], ep + 1)
        self.assertEqual(sec.files, {self._ident(self.key), self._ident(logchain._tree_path())})   # los nuevos dentro
        self.assertNotIn(old_ident, sec.files)

    def test_a_key_put_back_does_not_go_into_a_file_someone_left_there(self):
        self._set()
        data = self.key.read_bytes()
        os.unlink(self.key)
        fd = os.open(self.key, os.O_RDWR | os.O_CREAT, 0o600)              # el de otro, vacío
        self.addCleanup(os.close, fd)
        logchain._put_back(self.key, data)
        self.assertEqual(os.pread(fd, 4096, 0), b"")
        self.assertEqual(self.key.read_bytes(), data)
        self.assertNotEqual(os.fstat(fd).st_ino, os.stat(self.key).st_ino)

    def test_the_step_of_the_epoch_writes_in_place_only_into_a_file_the_set_keeps(self):
        sec = self._set()
        sec.files = {self._ident(self.key)}
        ino = os.stat(self.key).st_ino
        ep = logchain._read_key_file()[0]
        self.assertTrue(logchain.gate_op("lc_evolve", {"ep": ep, "head": "h"})["ok"])
        self.assertEqual(os.stat(self.key).st_ino, ino)
        sec.files = set()                                                    # uno que el conjunto no guarda
        self.assertTrue(logchain.gate_op("lc_evolve", {"ep": ep + 1, "head": "h"})["ok"])
        self.assertNotEqual(os.stat(self.key).st_ino, ino)
        self.assertEqual(logchain._read_key_file()[0], ep + 2)

    def test_a_full_set_never_drops_another_file(self):
        from arx.modules import bpflsm
        room = bpflsm.MAX_SEC_FILES - gatesign.Signer.TOTP_ROOM     # lo demás, libre para reescribir los secretos
        sec = self._set([(1, 1000 + n, 0) for n in range(room)])
        full = set(sec.files)
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        with self.assertRaises(OSError):
            self.k.signer.guard_new(r)
        self.assertEqual(sec.files, full)
        sec.files = {*list(full)[:-1], self._ident(self.key)}                # lleno, con el que se sustituye
        kfd = os.open(self.key, os.O_RDONLY)
        self.addCleanup(os.close, kfd)
        self.k.signer.guard_new(r, kfd)              # el nuevo, en el sitio reservado; el de antes sigue dentro
        self.assertIn(self._ident(self.key), sec.files)
        self.assertEqual(len(sec.files), room + 1)
        with self.assertRaises(OSError):            # ni así cabe otro: ninguno sale para hacerle sitio
            self.k.signer.guard_new(w, kfd)
        self.assertEqual(len(sec.files), room + 1)
        small = self._set([(1, 2000 + n, 0) for n in range(3)])             # un conjunto de antes, más pequeño
        small.files_cap = 4
        with self.assertRaises(OSError):
            self.k.signer.guard_new(r)
        self.assertEqual(len(small.files), 3)

    def test_a_key_that_cannot_be_put_back_is_said_once_and_tried_again(self):
        self.k.signer.seed(gatesign.WITNESS)
        (self.state / "witness.key").unlink()
        with mock.patch.object(gatesign, "_create_hex", mock.Mock(side_effect=OSError(28, "no space"))):
            self.k.signer.tick()
            self.k.signer.tick()
        said = [e for e in self.k.events if e["action"] == "self_key_unrestored"]
        self.assertEqual([(e["key"], e["why"]) for e in said], [("witness.key", "ENOSPC")])
        self.assertEqual({f["sev"] for f in selfprotect.findings(said)}, {"crit"})
        self.assertFalse((self.state / "witness.key").exists())
        self.k.signer.tick()                                                 # la vuelta siguiente
        self.assertTrue((self.state / "witness.key").exists())
        self.assertIn("self_key_restored", [e["action"] for e in self.k.events])

    def test_a_name_left_where_a_new_key_is_made_does_not_stop_it(self):
        self._set()
        (self.state / f".node.key.{os.getpid()}.tmp").write_bytes(b"x")
        self.k.signer.cache.clear()
        self.assertEqual(len(self.k.signer.seed(gatesign.NODE)), 32)


class TheSetHasRoomForTheKeys(unittest.TestCase):
    """The pinned set's «files»: the secrets file (two while it is rewritten), tpm-auth.key and the signing keys (one
    more while one replaces another) fit; what does not fit changes nothing and is said (never one dropped)."""

    def guard(self, cap):
        g = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        g.fds, g.files, g.files_cap, g.schema = {"files": -1}, set(), cap, bpflsm.SET_SCHEMA
        return g

    def test_what_arx_keeps_there_fits_with_room_to_replace_a_key(self):
        self.assertGreaterEqual(bpflsm.MAX_SEC_FILES, 2 + 1 + len(gatesign.KEY_FILES) + 1)
        self.assertEqual(bpflsm.SEC_MAP_SPECS["files"][2], bpflsm.MAX_SEC_FILES)

    def test_more_than_fits_changes_nothing(self):
        g = self.guard(3)
        with mock.patch.object(bpflsm, "map_update"), mock.patch.object(bpflsm, "map_delete"):
            g.set_files({(1, 1, 0), (1, 2, 0)})
            with self.assertRaises(OSError):
                g.set_files({(1, n, 0) for n in range(1, 5)})
            with self.assertRaises(OSError):
                g.add_file(1, 3, 0) or g.add_file(1, 4, 0)
        self.assertEqual(g.files, {(1, 1, 0), (1, 2, 0), (1, 3, 0)})

    def test_a_set_keeps_the_size_it_was_made_with(self):
        with mock.patch.object(bpflsm, "map_info", lambda fd: {"max": 8}):
            self.assertEqual(bpflsm.SecretGuard(None, {"files": 5}, {}, False).files_cap, 8)
        with mock.patch.object(bpflsm, "map_info", lambda fd: {"max": 16}):
            self.assertEqual(bpflsm.SecretGuard(None, {"files": 5}, {}, False).files_cap, 16)


class AFullSetFromBeforeTheUpgrade(_Signed):
    """A set of 8 adopted in an upgrade without a reboot, full as Arx fills it (the secrets file, tpm-auth.key and the
    five signing keys): the secrets file is always rewritten, a key replaced or put back always finds its room, nothing
    is dropped to make room, and what did not fit is said until the next reboot. The map is checked as the kernel
    does: a key more than it holds is refused."""
    TOTP = (1, 990001, 0)

    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.state = Path(os.environ["ARX_STATE_DIR"])
        with mock.patch.dict(logchain._KEY_HOOKS, room=lambda: False):   # 0.1.3: with this set, no logchain.tree
            logchain.append(self.state / "incidents.jsonl", {"kind": "incident", "sev": "low"})
        for name in (gatesign.WITNESS, gatesign.NODE, gatesign.X25519):
            self.k.signer.seed(name)
        tpmseal.auth_path().write_bytes(b"x" * 32)
        self.map, self.deleted = {}, []

        def update(fd, key, value):
            if key not in self.map and len(self.map) >= 8:
                raise bpflsm.BpfError(7, "E2BIG")
            self.map[key] = value

        def delete(fd, key):
            self.deleted.append(key)
            self.map.pop(key, None)
        for p in (mock.patch.object(bpflsm, "map_update", update), mock.patch.object(bpflsm, "map_delete", delete),
                  mock.patch.object(bpflsm, "file_generation", lambda fd: 0),
                  mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, dev: dev)):
            p.start()
            self.addCleanup(p.stop)
        g = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        g.path, g.fds, g.ids, g.created, g.files, g.files_cap, g.schema = None, {"files": 77}, {}, False, set(), 8, \
            bpflsm.SET_SCHEMA
        self.k.sec = self.g = g
        self.totp = self.TOTP
        self.sync()
        self.assertEqual(len(g.files), 7)

    def sync(self):
        """What the gate does in each turn: the secrets file and what _extra_guard lists (the keys where they are)."""
        self.g.set_files({self.totp} | self.k._extra_guard())

    def rewrite_totp(self):
        """As Keeper._write_totp: the new one in before the one before leaves."""
        new = (1, self.totp[1] + 1, 0)
        self.g.add_file(*new)
        self.totp = new
        self.sync()

    def test_the_per_line_keys_wait_for_a_set_with_room(self):
        self.assertFalse(self.k.signer.tree_room())
        self.assertNotIn("fs", logchain.gate_state())
        self.assertFalse(logchain._tree_path().exists())
        self.g.files_cap = 16
        self.assertEqual(logchain.gate_state()["fs"], {})

    def test_the_secrets_file_is_rewritten_with_the_set_full(self):
        self.rewrite_totp()
        self.assertIn(self.totp, self.g.files)
        self.assertEqual(len(self.g.files), 7)

    def test_a_key_replaced_finds_its_room_and_the_secrets_file_still_does(self):
        old = os.stat(self.state / "logchain.key").st_ino
        ep = logchain._read_key_file()[0]
        self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        new = os.stat(self.state / "logchain.key").st_ino
        self.assertIn(new, {i for _d, i, _g in self.g.files})
        self.assertNotIn(old, {i for _d, i, _g in self.g.files})
        self.rewrite_totp()
        self.assertIn(self.totp, self.g.files)
        self.assertIsNone(self.k.signer.full)

    def test_what_is_being_written_apart_is_not_dropped_by_the_turn_of_the_gate(self):
        real = os.rename

        def rename(a, b, **kw):
            self.sync()                              # el repaso del gate, aún sin la llave nueva en su sitio
            return real(a, b, **kw)
        ep = logchain._read_key_file()[0]
        with mock.patch.object(logchain.os, "rename", rename):
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        new = os.stat(self.state / "logchain.key").st_ino
        self.assertNotIn(new, [struct.unpack("<QII", k)[0] for k in self.deleted])
        self.sync()
        self.assertIn(new, {i for _d, i, _g in self.g.files})
        self.assertEqual(self.g.held, {})                    # el gate ya la ve en su sitio: es suya

    def test_a_key_put_back_waits_for_the_stale_entry_and_the_secrets_file_never_lacks_room(self):
        (self.state / "witness.key").unlink()
        self.k.signer.tick()                                 # su entrada de antes sigue en el conjunto
        self.rewrite_totp()                                  # el fichero de los secretos tiene sitio igual
        self.assertIn(self.totp, self.g.files)
        self.k.signer.tick()                                 # el repaso ya soltó la de antes: se repone
        self.assertTrue((self.state / "witness.key").exists())
        self.assertIn(os.stat(self.state / "witness.key").st_ino, {i for _d, i, _g in self.g.files})
        self.assertIsNone(self.k.signer.full)

    def test_a_key_file_that_does_not_reach_its_place_leaves_the_set(self):
        ep = logchain._read_key_file()[0]
        with mock.patch.object(logchain.os, "rename", mock.Mock(side_effect=OSError(5, "EIO"))), \
                self.assertRaises(OSError):
            logchain.gate_op("lc_rekey", {"ep": ep})
        self.assertIn(os.stat(self.state / "logchain.key").st_ino, {i for _d, i, _g in self.g.files})  # la de antes
        self.assertEqual(len(self.g.files), 7)
        self.sync()
        self.assertEqual(self.g.held, {})
        self.assertEqual(len(self.g.files), 7)

    def test_a_new_key_that_could_not_be_written_leaves_the_set(self):
        (self.state / "node.key").unlink()
        self.sync()
        n = len(self.g.files)
        self.k.signer.cache.pop(gatesign.NODE, None)
        with mock.patch.object(gatesign.os, "write", mock.Mock(side_effect=OSError(28, "ENOSPC"))), \
                self.assertRaises(OSError):
            gatesign._create_hex(self.state / "node.key", self.k.signer)
        self.assertEqual((len(self.g.files), self.g.held), (n, {}))

    def test_a_file_held_by_a_gate_that_died_leaves_the_set_and_the_disk(self):
        (self.state / "witness.key").unlink()                # una reposición a medias
        self.sync()
        tmp = self.state / f".witness.key.{'ab' * 8}.tmp"
        fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        self.k.signer.guard_new(fd)                          # retenido y escrito aparte; el gate se muere aquí
        os.write(fd, b"llave a medias")
        os.close(fd)
        orphan = os.stat(tmp).st_ino
        self.assertIn(orphan, {i for _d, i, _g in self.g.files})
        g2 = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)  # el gate siguiente adopta el conjunto (sin lo retenido)
        g2.path, g2.fds, g2.ids, g2.created, g2.files, g2.files_cap, g2.schema = None, {"files": 77}, {}, False, \
            set(self.g.files), 8, bpflsm.SET_SCHEMA
        self.k.sec = self.g = g2
        self.k.signer.close()
        self.k.signer = gatesign.Signer(self.k)
        with mock.patch.object(self.k.signer, "_other_gate", lambda: True):
            self.k.signer.tick()                             # con otro gate registrado, nada
        self.assertTrue(tmp.exists())
        self.k.signer.tick()                                 # el primer repaso con su conjunto: también reciente
        self.assertFalse(tmp.exists())
        self.assertEqual(self.k.signer.orphans_gone, 1)
        self.sync()
        self.assertNotIn(orphan, {i for _d, i, _g in self.g.files})
        self.assertEqual(len(self.g.files), 6)

    def test_after_the_first_sweep_a_recent_temporary_waits_and_one_being_written_stays(self):
        self.k.signer.tick()                                 # el primero, con su conjunto
        late = self.state / f".node.key.{'cd' * 8}.new"
        late.write_bytes(b"de otro gate")
        self.k.signer.tick()
        self.assertTrue(late.exists(), "reciente: puede ser de un gate que aún vive")
        old = time.time() - gatesign.ORPHAN_AGE_S - 5
        os.utime(late, (old, old))
        mine = self.state / f".node.key.{'ef' * 8}.new"
        fd = os.open(mine, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        self.addCleanup(os.close, fd)
        (self.state / "witness.key").unlink()                # sitio para retenerlo
        self.sync()
        self.k.signer.guard_new(fd, path=self.state / "node.key")
        os.utime(mine, (old, old))                           # lo escribe este gate, y tarda
        self.k.signer.tick()
        self.assertFalse(late.exists())
        self.assertTrue(mine.exists())

    def test_only_a_key_leaves_first_never_the_gates_other_files(self):
        auth = tpmseal.auth_path()
        before = auth.read_bytes()
        key = self.state / "logchain.key"
        key.unlink()
        os.link(auth, key)                                   # su ruta, con el inodo de tpm-auth.key
        self.sync()
        ep = (0, None)
        with mock.patch.object(logchain, "_read_key_file", lambda: (ep[0], b"k" * 32)):
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": 0})["ok"])
        self.assertEqual(auth.read_bytes(), before)          # ni sobrescrito
        self.assertIn(os.stat(auth).st_ino, {i for _d, i, _g in self.g.files})   # ni fuera del conjunto
        self.assertNotEqual(os.stat(key).st_ino, os.stat(auth).st_ino)
        self.sync()
        state = self.state / "gate-auth.json"
        state.write_bytes(b"{}")
        before = state.read_bytes()
        key.unlink()
        os.link(state, key)                                  # el estado sellado del gate en la ruta de la llave
        self.sync()
        with mock.patch.object(logchain, "_read_key_file", lambda: (ep[0], b"k" * 32)):
            try:
                logchain.gate_op("lc_rekey", {"ep": 0})
            except OSError:
                pass                                         # sin sitio (ocupa el de la llave): no se escribe nada
        self.assertEqual(state.read_bytes(), before)
        self.assertEqual(os.stat(state).st_nlink, 1 if os.stat(key).st_ino != os.stat(state).st_ino else 2)

    def _orphan(self, name="witness.key", data=b"llave a medias"):
        tmp = self.state / f".{name}.{'cd' * 8}.tmp"
        tmp.write_bytes(data)
        old = time.time() - gatesign.ORPHAN_AGE_S - 5
        os.utime(tmp, (old, old))
        return tmp

    def test_an_orphan_is_wiped_before_it_goes(self):
        tmp = self._orphan()
        fd = os.open(tmp, os.O_RDONLY)                       # quien lo tuviera abierto ya no lee la llave
        self.addCleanup(os.close, fd)
        self.assertEqual(gatesign._drop_orphans(), 1)
        self.assertEqual(set(os.pread(fd, 64, 0)), {0})
        self.assertFalse(tmp.exists())

    def test_an_orphan_with_another_name_or_while_another_gate_is_registered_stays(self):
        tmp = self._orphan()
        os.link(tmp, self.state / "otro-nombre")             # otro nombre: no es solo un temporal de Arx
        renamed = []
        real = gatesign.os.rename
        with mock.patch.object(gatesign.os, "rename", lambda a, b: renamed.append(b) or real(a, b)):
            self.assertEqual(gatesign._drop_orphans(), 0)
        self.assertEqual(renamed, [])                        # ni se reclama
        self.assertEqual(tmp.read_bytes(), b"llave a medias")
        os.unlink(self.state / "otro-nombre")
        alive = {4242: (1, 777)}                              # un proceso vivo: su padre y su comienzo
        with mock.patch.object(selfprotect, "_stat", alive.get):
            self.g.who = {(4242, bpflsm.ROLE_GATE, 777)}     # el gate de antes, registrado y vivo
            self.k.signer.tick()
            self.assertTrue(tmp.exists())
            self.assertIsNone(self.k.signer.orphans_gone)
            for gone in ((4242, bpflsm.ROLE_GATE, 5), (2 ** 22 + 7, bpflsm.ROLE_GATE, 777)):
                self.g.who = {gone}                          # otro con su pid, o uno que ya no vive: no cuenta
                self.assertFalse(self.k.signer._other_gate())
        self.g.who = set()
        self.k.signer.tick()
        self.assertFalse(tmp.exists())

    def test_an_orphan_claimed_and_not_removed_is_seen_again(self):
        tmp = self._orphan()
        with mock.patch.object(gatesign.os, "unlink", mock.Mock(side_effect=OSError(5, "EIO"))):
            self.assertEqual(gatesign._drop_orphans(), 0)
        left = [n for n in os.listdir(self.state) if n.startswith(".arx-orphan.")]
        self.assertEqual(len(left), 1)
        self.assertFalse(tmp.exists())
        self.assertEqual(gatesign._drop_orphans(), 1)
        self.assertEqual([n for n in os.listdir(self.state) if n.startswith(".arx-orphan.")], [])

    def test_an_orphan_swapped_while_it_is_claimed_is_left_alone(self):
        tmp = self._orphan()
        real = gatesign.os.rename
        swapped = {"done": False}

        def rename(a, b):
            if not swapped["done"] and str(a) == str(tmp):
                swapped["done"] = True
                other = self.state / "otro"
                other.write_bytes(b"de otro")
                os.replace(other, tmp)                      # entre el stat y la reclamación, otro fichero
            return real(a, b)
        with mock.patch.object(gatesign.os, "rename", rename):
            self.assertEqual(gatesign._drop_orphans(), 0)
        self.assertEqual(tmp.read_bytes(), b"de otro")

    def test_an_orphan_is_claimed_before_it_is_wiped(self):
        tmp = self._orphan()
        real = gatesign.os.pwrite
        seen = []

        def pwrite(fd, data, off):
            seen.append(tmp.exists())
            return real(fd, data, off)
        with mock.patch.object(gatesign.os, "pwrite", pwrite):
            self.assertEqual(gatesign._drop_orphans(), 1)
        self.assertEqual(seen, [False])                      # ya no estaba en su nombre cuando se puso a ceros

    def test_only_a_registered_gate_that_still_lives_is_another_gate(self):
        born = {4242: (1, 777)}
        with mock.patch.object(selfprotect, "_stat", lambda pid: born.get(pid)):
            self.g.who = {(4242, bpflsm.ROLE_GATE, 777)}
            self.assertTrue(self.k.signer._other_gate())
            self.g.who = {(4242, bpflsm.ROLE_GATE, 778)}             # su número, de otro proceso ahora
            self.assertFalse(self.k.signer._other_gate())
            self.g.who = {(4243, bpflsm.ROLE_GATE, 777)}             # ya no vive
            self.assertFalse(self.k.signer._other_gate())
            self.g.who = {(4242, bpflsm.ROLE_GUARD, 777)}            # el guardián no es otro gate
            self.assertFalse(self.k.signer._other_gate())

    def test_the_old_key_waits_until_the_new_name_is_on_disk(self):
        old_ino = os.stat(self.state / "logchain.key").st_ino
        watch = os.open(self.state / "logchain.key", os.O_RDONLY)
        self.addCleanup(os.close, watch)
        ep = logchain._read_key_file()[0]
        with mock.patch.object(logchain, "_dir_sync", mock.Mock(side_effect=OSError(5, "EIO"))):
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        self.assertNotEqual(set(os.pread(watch, 64, 0)), {0})   # aún no: tras un corte la ruta podría volver a él
        self.assertEqual(len(self.k.signer._retiring), 1)
        self.k.signer.tick()
        self.assertEqual(set(os.pread(watch, 64, 0)), {0})
        self.assertNotIn(old_ino, {i for _d, i, _g in self.g.files})

    def test_the_new_name_goes_to_disk_also_without_a_file_before(self):
        from arx.modules import vitals
        vitals.reset()
        self.addCleanup(vitals.reset)
        key = self.state / "logchain.key"
        data = key.read_bytes()
        synced = []
        key.unlink()
        self.sync()
        with mock.patch.object(logchain, "_dir_sync", lambda d: synced.append(str(d))):
            logchain._put_back(key, data)
        self.assertEqual(synced, [str(self.state)])
        self.sync()                                          # el gate la ve en su sitio
        key.unlink()
        self.sync()
        with mock.patch.object(logchain, "_dir_sync", mock.Mock(side_effect=OSError(5, "EIO"))):
            logchain._put_back(key, data)                    # no lanza: se cuenta
        self.assertEqual(key.read_bytes(), data)
        self.assertIn("logchain._key_file_new", vitals.silenced_status()["where"])

    def test_a_retirement_that_keeps_failing_waits_for_the_next_turn(self):
        fd = os.open(self.state / "logchain.key", os.O_RDONLY)
        self.k.signer._retiring.append((fd, None))
        with mock.patch.object(logchain.os, "fstat", mock.Mock(side_effect=OSError(5, "EIO"))):
            self.k.signer.tick()                             # no se queda dando vueltas
        self.assertEqual(len(self.k.signer._retiring), 1)

    def test_holds_belong_to_their_owner(self):
        for name in ("witness.key", "node.key"):             # sitio para lo de esta prueba
            (self.state / name).unlink()
        self.sync()
        self.g.hold_file(1, 990900, 0, owner=gatesign.HOLD_OWNER)
        self.g.add_file(1, 990901, 0)                        # lo de otro no suelta lo retenido
        self.g.release_file(1, 990900, owner="otro")         # ni otro dueño
        self.sync()                                          # ni el repaso que aún no lo ve en su ruta
        self.assertIn((1, 990900, 0), self.g.files)
        self.assertEqual({k: v[0] for k, v in self.g.held.items()}, {(1, 990900, 0): gatesign.HOLD_OWNER})
        self.g.release_file(1, 990900, owner=gatesign.HOLD_OWNER)
        self.assertNotIn((1, 990900, 0), self.g.files)

    def _open_fds(self) -> int:
        return len(os.listdir("/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"))

    def test_a_key_written_apart_stays_in_the_set_however_long_its_write_takes(self):
        clock = {"m": time.monotonic(), "w": time.time()}
        real_fsync, seen = os.fsync, []

        def slow_fsync(fd):
            clock["m"] += 3600.0                             # una hora de disco lento
            clock["w"] += 3600.0
            self.sync()                                      # el repaso del gate, que aún no la ve en su ruta
            seen.append((os.fstat(fd).st_ino, self.k.signer._ident(fd) in self.g.files))
            return real_fsync(fd)
        ep = logchain._read_key_file()[0]
        with mock.patch.object(bpflsm.time, "monotonic", lambda: clock["m"]), \
                mock.patch.object(bpflsm.time, "time", lambda: clock["w"]), \
                mock.patch.object(logchain.os, "fsync", slow_fsync):
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        new = os.stat(self.state / "logchain.key").st_ino
        self.assertEqual([kept for ino, kept in seen if ino == new], [True])
        self.assertIn(new, {i for _d, i, _g in self.g.files})
        self.sync()
        self.assertEqual(self.g.held, {})                    # vista en su ruta: suelta, y su descriptor cerrado
        self.assertIn(new, {i for _d, i, _g in self.g.files})

    def test_a_hold_stays_while_its_file_is_open_even_without_a_name(self):
        for name in ("witness.key", "node.key"):
            (self.state / name).unlink()
        self.sync()
        tmp = self.state / f".node.key.{'12' * 8}.tmp"
        fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        self.addCleanup(os.close, fd)
        key = self.k.signer.guard_new(fd, path=self.state / "node.key")
        tmp.unlink()                                         # sin nombre, y el gate aún lo tiene abierto
        for _ in range(3):
            self.sync()
        self.assertIn(key, self.g.files)
        self.assertIn(key, self.g.held)

    def test_the_turn_of_the_gate_never_lets_a_hold_go(self):
        (self.state / "witness.key").unlink()
        self.sync()
        tmp = self.state / f".witness.key.{'34' * 8}.new"
        fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        self.addCleanup(os.close, fd)
        key = self.k.signer.guard_new(fd, path=self.state / "witness.key")
        os.link(tmp, self.state / "witness.key")             # ya en su ruta, y el repaso lo pide
        self.g.set_files({self.totp, key} | self.k._extra_guard())
        self.sync()
        self.assertIn(key, self.g.held)                      # solo su dueño lo suelta (keyfiles)

    def _order(self):
        """What happens to a file written apart, in order: its name removed, a descriptor closed, a hold settled or
        released (as keyfiles does it)."""
        events, real_close, real_unlink = [], os.close, os.unlink
        g = self.g
        real_release, real_settle = g.release_file, g.settle_file

        def close(fd):
            try:
                ino = os.fstat(fd).st_ino
            except OSError:
                ino = None
            events.append(("close", ino))
            return real_close(fd)

        def unlink(p, *a, **kw):
            try:
                ino = os.stat(p, follow_symlinks=False).st_ino
            except OSError:
                ino = None
            events.append(("unlink", ino))
            return real_unlink(p, *a, **kw)
        patches = [mock.patch.object(os, "close", close), mock.patch.object(os, "unlink", unlink),
                   mock.patch.object(g, "release_file", lambda d, i, owner="": (events.append(("release", i)),
                                                                                real_release(d, i, owner=owner))),
                   mock.patch.object(g, "settle_file", lambda d, i, owner="": (events.append(("settle", i)),
                                                                               real_settle(d, i, owner=owner)))]
        return events, patches

    def test_a_write_that_fails_midway_closes_before_it_leaves_the_set(self):
        before = self._open_fds()
        held_before = dict(self.g.held)
        ep = logchain._read_key_file()[0]
        events, patches = self._order()
        for p in patches:
            p.start()
        try:
            with mock.patch.object(logchain.os, "pwrite", mock.Mock(side_effect=OSError(5, "EIO"))), \
                    self.assertRaises(OSError):
                logchain.gate_op("lc_rekey", {"ep": ep})
        finally:
            for p in reversed(patches):
                p.stop()
        gone = [i for what, i in events if what == "release"]
        self.assertEqual(len(gone), 1)
        mine = [what for what, i in events if i == gone[0]]
        self.assertEqual(mine, ["unlink", "close", "release"])
        self.assertEqual([n for n in os.listdir(self.state) if statefile.KEY_TEMP.match(n)], [])
        self.sync()
        self.assertEqual((self.g.held, self._open_fds()), (held_before, before))
        (self.state / "node.key").unlink()                   # lo mismo en una llave que se repone (gatesign)
        self.sync()
        events, patches = self._order()
        for p in patches:
            p.start()
        try:
            with mock.patch.object(gatesign.os, "write", mock.Mock(side_effect=OSError(5, "EIO"))), \
                    self.assertRaises(OSError):
                gatesign._create_hex(self.state / "node.key", self.k.signer)
        finally:
            for p in reversed(patches):
                p.stop()
        gone = [i for what, i in events if what == "release"]
        self.assertEqual([what for what, i in events if i == gone[0]], ["unlink", "close", "release"])
        self.assertEqual((self.g.held, self._open_fds()), (held_before, before))

    def test_a_key_that_reaches_its_path_passes_from_held_to_named_without_leaving_the_set(self):
        ep = logchain._read_key_file()[0]
        old = os.stat(self.state / "logchain.key").st_ino
        events, patches = self._order()
        for p in patches:
            p.start()
        try:
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        finally:
            for p in reversed(patches):
                p.stop()
        new = os.stat(self.state / "logchain.key").st_ino
        self.assertEqual([what for what, i in events if i == new and what != "unlink"], ["close", "settle"])
        self.assertNotIn(new, [struct.unpack("<QII", k)[0] for k in self.deleted])   # nunca fuera del mapa
        self.assertIn(new, {i for _d, i, _g in self.g.files})
        self.assertEqual([v[2] for v in self.g.held.values()], [True])   # asentada: retenida hasta que la vean
        self.sync()                                          # un repaso con la generación de ahora la ve en su ruta
        self.assertEqual(self.g.held, {})
        self.assertNotIn(new, [struct.unpack("<QII", k)[0] for k in self.deleted])
        self.assertEqual([what for what, i in events if i == old][-2:], ["close", "release"])   # la de antes: cerrada y fuera
        self.sync()
        self.assertIn(new, {i for _d, i, _g in self.g.files})

    def stale_turn(self):
        """A turn of the gate that computes its list by path before something else happens (and applies it after)."""
        gen = self.g.generation()
        want = {self.totp} | self.k._extra_guard()
        return lambda: self.g.set_files(want, gen=gen)

    def test_a_turn_computed_before_a_key_reached_its_path_does_not_take_it_out(self):
        apply = self.stale_turn()                            # el repaso calcula con la llave de antes…
        ep = logchain._read_key_file()[0]
        self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])   # …la nueva llega y se asienta…
        new = os.stat(self.state / "logchain.key").st_ino
        self.assertFalse(apply())                            # …y lo calculado antes solo añade
        self.assertIn(new, {i for _d, i, _g in self.g.files})
        self.assertNotIn(new, [struct.unpack("<QII", k)[0] for k in self.deleted])
        self.assertTrue(self.k._set_files(lambda: {self.totp} | self.k._extra_guard()))   # otra vez, ya: la ve
        self.assertEqual(self.g.held, {})
        self.assertIn(new, {i for _d, i, _g in self.g.files})

    def test_a_turn_computed_after_the_key_reached_its_path_lets_the_hold_go(self):
        ep = logchain._read_key_file()[0]
        self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        new = os.stat(self.state / "logchain.key").st_ino
        self.assertTrue(self.stale_turn()())                 # calculado ya con la nueva en su ruta
        self.assertEqual(self.g.held, {})
        self.assertIn(new, {i for _d, i, _g in self.g.files})

    def test_a_slow_turn_never_takes_out_what_entered_while_it_computed(self):
        real = self.k._extra_guard

        def slow():
            out = real()
            if not done:                                     # mientras calcula, la llave se repone y se asienta
                done.append(1)
                (self.state / "node.key").unlink()
                self.sync()                                  # (su entrada de antes sale: deja sitio)
                self.k.signer.tick()
            return out
        done = []
        kept = open(self.state / "node.key", "rb")       # abierto: su inodo no se reutiliza para la que entra
        self.addCleanup(kept.close)
        before = os.fstat(kept.fileno()).st_ino
        self.assertTrue(self.k._set_files(lambda: {self.totp} | slow()))
        new = os.stat(self.state / "node.key").st_ino
        self.assertNotEqual(new, before)
        self.assertIn(new, {i for _d, i, _g in self.g.files})
        self.assertNotIn(new, [struct.unpack("<QII", k)[0] for k in self.deleted])

    def test_a_file_added_while_a_turn_computed_is_not_taken_out(self):
        """Not only keys: whatever enters the set while a turn computes its list by path (the secrets file rewritten,
        which is added before the one before leaves, and is at its path from then on) stays; the turn computes again
        at once and then sees it."""
        added, present = (1, 990777, 0), set()
        real = self.k._extra_guard

        def by_path():
            out = real() | set(present)                      # lo que ve en las rutas al calcular
            if not present:
                self.g.add_file(*added)                      # entra mientras el repaso calcula…
                present.add(added)                           # …y desde ahora está en su ruta
            return out
        self.assertTrue(self.k._set_files(lambda: {self.totp} | by_path()))
        self.assertIn(added, self.g.files)
        present.clear()
        gen = self.g.generation()
        want = {self.totp} | real()
        self.g.add_file(*added)
        self.assertFalse(self.g.set_files(want, gen=gen))    # lo calculado antes solo añade
        self.assertIn(added, self.g.files)

    def test_a_thousand_put_backs_with_a_stale_turn_each_time(self):
        files = len(self.g.files)
        with mock.patch.object(logchain.os, "fsync", lambda fd: None), \
                mock.patch.object(gatesign.os, "fsync", lambda fd: None):
            for i in range(1000):
                name = ("node.key", "witness.key")[i % 2]
                (self.state / name).unlink()
                self.sync()                                  # su entrada de antes sale
                apply = self.stale_turn()                    # un repaso que calcula sin la nueva
                self.k.signer.tick()                         # se repone y se asienta
                new = os.stat(self.state / name).st_ino
                apply()
                self.assertIn(new, {x for _d, x, _g in self.g.files}, i)
                self.sync()
        self.assertEqual((len(self.g.files), self.g.held), (files, {}))

    def test_a_thousand_failures_in_a_row_leave_the_set_as_it_was(self):
        before, files = self._open_fds(), set(self.g.files)
        fails = [("pwrite", OSError(28, "ENOSPC")), ("fsync", OSError(30, "EROFS")), ("rename", OSError(5, "EIO"))]
        for i in range(1000):
            what, err = fails[i % 3]
            ep = logchain._read_key_file()[0]
            with mock.patch.object(logchain.os, what, mock.Mock(side_effect=err)), self.assertRaises(OSError):
                logchain.gate_op("lc_rekey", {"ep": ep})
        self.sync()
        self.assertEqual((self.g.files, self.g.held, self._open_fds()), (files, {}, before))
        self.assertEqual([n for n in os.listdir(self.state) if statefile.KEY_TEMP.match(n)], [])

    def test_the_names_of_the_temporaries_are_the_ones_the_state_registry_knows(self):
        names, real_rename, real_link = [], os.rename, os.link

        def rename(a, b, **kw):
            names.extend(os.path.basename(str(x)) for x in (a, b))
            return real_rename(a, b, **kw)

        def link(a, b, **kw):
            names.append(os.path.basename(str(a)))
            return real_link(a, b, **kw)
        ep = logchain._read_key_file()[0]
        with mock.patch.object(logchain.os, "rename", rename):
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])    # logchain._key_file_new
        (self.state / "node.key").unlink()
        self.sync()
        with mock.patch.object(gatesign.os, "link", link):
            self.k.signer.tick()                                                # gatesign._create_hex
        left = self.state / f".witness.key.{'56' * 8}.tmp"
        left.write_bytes(b"x")
        old = time.time() - gatesign.ORPHAN_AGE_S - 5
        os.utime(left, (old, old))
        with mock.patch.object(gatesign.os, "rename", rename):
            self.k.signer.tick()                                                # el reclamado de _drop_orphans
        temps = [n for n in names if n not in gatesign.KEY_FILES]
        self.assertEqual(len(temps), 4, names)
        for n in temps:
            self.assertTrue(statefile.KEY_TEMP.match(n), n)                     # lo que el gate quita al arrancar
            self.assertTrue(statefile._guarded_name(n), n)                      # lo que los recorridos no abren
            self.assertTrue(statefile.covers(n), n)                             # el registro del estado

    def test_no_descriptor_is_lost_over_a_thousand_turns(self):
        before = self._open_fds()
        with mock.patch.object(logchain.os, "fsync", lambda fd: None), \
                mock.patch.object(gatesign.os, "fsync", lambda fd: None):
            for i in range(1000):
                name = ("node.key", "logchain.key")[i % 2]
                (self.state / name).unlink()
                self.sync()                                  # su entrada de antes sale del conjunto
                self.k.signer.tick()                         # se repone desde memoria, retenida y escrita aparte
                self.sync()                                  # vista en su ruta: suelta
        self.assertEqual(self.g.held, {})
        self.assertEqual(self._open_fds(), before)
        self.assertEqual([n for n in os.listdir(self.state) if statefile.KEY_TEMP.match(n)], [])

    def test_the_replaced_key_is_kept_in_memory_even_if_the_old_file_cannot_be_wiped(self):
        from arx.modules import vitals
        vitals.reset()
        self.addCleanup(vitals.reset)
        old_ino = os.stat(self.state / "logchain.key").st_ino
        watch = os.open(self.state / "logchain.key", os.O_RDONLY)
        self.addCleanup(os.close, watch)
        real = logchain.os.pwrite
        failing = {"on": True}

        def pwrite(fd, data, off):
            if failing["on"] and os.fstat(fd).st_ino == old_ino and set(data) == {0}:
                raise OSError(5, "EIO")
            return real(fd, data, off)
        ep = logchain._read_key_file()[0]
        with mock.patch.object(logchain.os, "pwrite", pwrite):
            self.assertTrue(logchain.gate_op("lc_rekey", {"ep": ep})["ok"])
        new = (self.state / "logchain.key").read_bytes()
        self.assertEqual(self.k.signer.log_copy["logchain.key"], new)   # lo que repondría es la llave nueva
        self.assertIn("logchain._retire", vitals.silenced_status()["where"])
        self.assertEqual(len(self.k.signer._retiring), 1)
        self.assertNotEqual(set(os.pread(watch, 64, 0)), {0})
        failing["on"] = False
        self.k.signer.tick()                                 # se reintenta: a ceros y fuera
        self.assertEqual(self.k.signer._retiring, [])
        self.assertEqual(set(os.pread(watch, 64, 0)), {0})
        self.assertNotIn(old_ino, {i for _d, i, _g in self.g.files})

    def test_a_key_put_back_that_could_not_be_written_leaves_nothing_held(self):
        (self.state / "witness.key").unlink()
        self.sync()
        n = len(self.g.files)
        with mock.patch.object(gatesign.os, "write", mock.Mock(side_effect=OSError(28, "ENOSPC"))):
            self.k.signer.tick()
        self.assertEqual((len(self.g.files), self.g.held), (n, {}))

    def test_a_full_set_in_the_turn_of_the_gate_is_counted(self):
        from arx.modules import vitals
        vitals.reset()
        self.addCleanup(vitals.reset)
        self.k.totp_inode = None
        with mock.patch.object(self.k, "_sync_extra", mock.Mock(side_effect=OSError(28, "ENOSPC"))), \
                mock.patch.object(self.k, "_live_guard", lambda: None), \
                mock.patch.object(self.g, "set_who", lambda want: None, create=True):
            self.k._sync_secrets()
        self.assertIn("selfprotect.Keeper._sync_set", vitals.silenced_status()["where"])

    def test_what_did_not_fit_is_said_until_the_next_reboot(self):
        from arx.modules import doctor
        self.g.add_file(1, 990777, 0)                        # algo más en el conjunto: ya no hay sitio libre
        (self.state / "node.key").unlink()
        self.k.signer.tick()
        self.assertEqual(self.k.signer.full["cap"], 8)
        st = {"secrets": "kernel", "keys_full": self.k.signer.full}
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
            c = doctor.check_gate_secrets({})
        self.assertEqual(c["status"], doctor.WARN)
        self.assertIn("próximo reinicio", c["detail"])


class TheNeedrestartConfiguration(unittest.TestCase):
    """needrestart leaves Arx's units alone in every installation: the packages bring its configuration, and
    `arx service install` (and the guardian's sweep, if needrestart comes later) puts it where there is none."""

    def setUp(self):
        from arx.modules import service
        self.service = service
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.dir = os.path.join(self.d, "needrestart")
        self.conf = os.path.join(self.dir, "conf.d", "50-arx.conf")
        for p in (mock.patch.object(service, "NEEDRESTART_DIR", self.dir),
                  mock.patch.object(service, "NEEDRESTART_CONF", self.conf)):
            p.start()
            self.addCleanup(p.stop)

    def test_only_where_needrestart_is_and_only_when_it_differs(self):
        self.assertFalse(self.service.ensure_needrestart())
        self.assertFalse(os.path.exists(self.conf))
        os.makedirs(self.dir)
        self.assertTrue(self.service.ensure_needrestart())
        with open(self.conf, encoding="utf-8") as f:
            self.assertEqual(f.read(), self.service.NEEDRESTART_TEXT)
        self.assertFalse(self.service.ensure_needrestart())
        with open(self.conf, "w", encoding="utf-8") as f:
            f.write("# otra cosa\n")
        self.assertTrue(self.service.ensure_needrestart())

    def test_the_sweep_puts_it_when_needrestart_comes_later(self):
        from arx.modules import guard
        os.makedirs(self.dir)
        self.assertEqual(guard._needrestart_keep(), [])
        self.assertTrue(os.path.exists(self.conf))
        with open(guard.__file__, encoding="utf-8") as f:
            self.assertIn("_quietly(_needrestart_keep, [])", f.read())

    def test_service_install_puts_it(self):
        called = []

        class Stop(Exception):
            pass
        with mock.patch.object(self.service, "install_writers", lambda: []), \
                mock.patch.object(self.service, "ensure_needrestart", lambda: called.append(1)), \
                mock.patch.object(self.service, "_prereqs_ok", mock.Mock(side_effect=Stop)):
            with self.assertRaises(Stop):
                self.service.install()
        self.assertEqual(called, [1])

    def test_both_packages_bring_the_same_text(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "packaging", "build-deb.sh"), encoding="utf-8") as f:
            deb = f.read()
        seg = deb[deb.index('mkdir -p "$PKG/etc/needrestart/conf.d"'):]
        seg = seg[:seg.index('chmod 0644 "$PKG/etc/needrestart/conf.d/50-arx.conf"')]
        import subprocess
        out = subprocess.run(["sh", "-c", seg.replace("$PKG", self.d)], capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        with open(os.path.join(self.d, "etc/needrestart/conf.d/50-arx.conf"), encoding="utf-8") as f:
            self.assertEqual(f.read(), self.service.NEEDRESTART_TEXT)
        with open(os.path.join(root, "packaging", "build-rpm.sh"), encoding="utf-8") as f:
            rpm = f.read()
        self.assertIn("service.NEEDRESTART_TEXT", rpm)
        self.assertIn("\n%config(noreplace) /etc/needrestart/conf.d/50-arx.conf\n", rpm)


class WhatTheGuardianWroteUnsealed(_Signed):
    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"
        self.addCleanup(logchain._own_unsealed.clear)
        logchain._own_unsealed.clear()
        logchain.append(self.path, {"kind": "incident", "sev": "low"})

    def test_bound_as_it_was_even_with_other_lines_between(self):
        logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high", "n": 1}, "gate: not sealing")
        with mock.patch.object(config, "_degrade", [False]):
            logchain.append_unsealed(self.path, {"kind": "account_authorized", "sev": "info"}, "cli")
        logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high", "n": 2}, "gate: not sealing")
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.assertNotIn(b"log_tamper", self.path.read_bytes())
        self.assertEqual(logchain._own_unsealed, [])

    def test_changed_before_it_was_bound_is_said(self):
        logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high", "n": 1}, "gate: not sealing")
        raw = self.path.read_bytes().replace(b'"sev": "high"', b'"sev": "low"')
        self.path.write_bytes(raw)
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.assertIn(b"log_tamper", self.path.read_bytes())

    def test_all_of_it_removed_before_it_was_bound_is_said(self):
        sealed = self.path.read_bytes()
        logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high", "n": 1}, "gate: not sealing")
        logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high", "n": 2}, "gate: not sealing")
        self.path.write_bytes(sealed)                       # el fichero vuelve a medir lo que dejó sellado
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        tamper = [json.loads(x) for x in self.path.read_bytes().split(b"\n") if b"log_tamper" in x]
        self.assertEqual([t["found"]["own"] for t in tamper], [2])
        self.assertEqual(logchain._own_unsealed, [])

    def test_with_nothing_of_its_own_pending_the_same_size_is_clean(self):
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 2})
        self.assertNotIn(b"log_tamper", self.path.read_bytes())

    def test_the_late_line_says_what_it_wrote(self):
        logchain._gate_wait.update(since=time.time() - 70, unsealed=1, waited=1)
        self.addCleanup(logchain._gate_wait.update, since=None, unsealed=0, waited=0)
        logchain.append_unsealed(self.path, {"kind": "incident", "sev": "high", "n": 1}, "gate: not sealing")
        logchain._gate_back(self.path)
        late = [json.loads(x) for x in self.path.read_bytes().split(b"\n") if b"log_gate_late" in x][-1]
        self.assertEqual(late["unsealed_own"]["n"], 1)


class WhatOnlyItsPermissionGets(_Signed):
    def test_the_proof_of_a_pairing_and_the_anchor_need_configure(self):
        self.pid = CLI
        self.assertEqual(self.ask({"op": "sign_pair", "code": "AAAA", "url": "u"})["why"], "who")
        self.grant("maintain", "witness test")
        self.assertEqual(self.ask({"op": "sign_pair", "code": "AAAA", "url": "u", **gatesign._AUTH})["why"], "who")
        self.grant("configure", "witness add")
        r = self.ask({"op": "sign_pair", "code": "AAAA", "url": "u", "pin": "cd" * 32, "wkey": "ef" * 32,
                      **gatesign._AUTH})
        self.assertTrue(r["ok"])
        self.assertEqual(self.k.signer._witness_key("cd" * 32), "ef" * 32)   # el gate guarda la llave del testigo

    def test_with_accounts_the_word_is_not_enough(self):
        self.k.word = {"x": 1}
        with mock.patch.object(config, "verify_word", lambda w, stored: True):
            self.pid = CLI
            r = self.ask({"op": "sign_beat", "word": "palabra", "data": {"beat": self.beat(pid=CLI, source="cli")}})
        self.assertEqual(r["why"], "who")

    def test_without_accounts_the_word_signs(self):
        self.k.word = {"x": 1}
        with mock.patch.dict(self.k.accts, {"accounts": {}}), \
                mock.patch.object(config, "verify_word", lambda w, stored: w == "palabra"):
            self.pid = CLI
            r = self.ask({"op": "sign_beat", "word": "palabra", "data": {"beat": self.beat(pid=CLI, source="cli")}})
            bad = self.ask({"op": "sign_beat", "word": "otra", "data": {"beat": self.beat(pid=CLI, source="cli")}})
        self.assertTrue(r["ok"], r)
        self.assertEqual(bad["why"], "who")

    def test_who_may_send_a_body(self):
        sg = self.k.signer
        self.assertFalse(sg.body_ok("sign_beat", {}, CLI))
        self.assertFalse(sg.body_ok("sign_node", {}, CLI))
        self.assertTrue(sg.body_ok("lc_seal", {}, GUARD))
        self.assertFalse(sg.body_ok("sign_keys", {}, GUARD))
        self.pid = CLI
        self.grant("maintain", "witness test")
        self.assertTrue(sg.body_ok("sign_beat", dict(gatesign._AUTH), CLI))
        self.assertFalse(sg.body_ok("sign_node", dict(gatesign._AUTH), CLI))
        with mock.patch.object(selfprotect, "is_service", lambda pid: False):
            self.assertEqual(self.k._body_why({"op": "sign_beat", "body": 10}, CLI), "skip")
            self.assertIsNone(self.k._body_why({"op": "sign_beat", "body": 10, **gatesign._AUTH}, CLI))

    def test_the_client_checks_what_the_gate_signed(self):
        self.pid = GUARD
        good = self.ask
        with mock.patch.object(selfprotect, "ask_gate",
                               lambda req, timeout=3.0, path=None, limit=8192:
                               {**good(req), "sig": "00" * 64} if req.get("op") == "sign_beat" else good(req)):
            with self.assertRaises(gatesign.Unavailable):
                gatesign.seal_beat(self.beat())


class WhatTheLogOpsTake(_Signed):
    def setUp(self):
        super().setUp()
        self.pid = GUARD
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"
        logchain.append(self.path, {"kind": "incident", "sev": "low"})
        self.st = logchain._load_state()
        self.ep = logchain._gate_state(fresh=True)["ep"]

    def seal(self, items):
        return self.ask({"op": "lc_seal", "data": {"ep": self.ep, "seq": self.st["seq"], "head": self.st["head"],
                                                   "kd2": self.st.get("kd2"), "items": items}})

    def test_lines_and_their_extras_as_they_come(self):
        self.assertTrue(self.seal([[{"kind": "x"}, None]])["ok"])
        self.assertEqual(self.seal([[{"kind": "x", logchain.FIELD: {"seq": 1}}, None]])["why"], "items")
        self.assertEqual(self.seal([[{"kind": "x"}, {"mac": "0" * 64}]])["why"], "items")
        self.assertEqual(self.seal([[{"kind": "x"}, {"cont": {}}]])["ok"], True)

    def test_a_public_seal_is_not_started_twice(self):
        self.assertEqual(self.ask({"op": "lc_sign_start", "ep": self.ep + 1})["why"], "exists")

    def test_the_check_is_only_for_the_epoch_of_now(self):
        line = logchain.parse(self.path.read_bytes().split(b"\n")[-2])
        k = logchain._read_key_file()
        other = {**line, logchain.FIELD: {**line[logchain.FIELD], "ep": k[0] + 1}}
        other[logchain.FIELD]["mac"] = logchain.mac_of(k[1], other)
        self.assertEqual(self.ask({"op": "lc_check", "data": {"bodies": [other]}})["checks"], [None])

    def test_only_the_announced_key_is_promoted(self):
        r = self.ask({"op": "lc_cert", "id": self.st["id"], "seq": self.st["seq"], "head": self.st["head"],
                      "ep": self.ep + 1, "keep": self.st.get("keep") or ""})
        self.assertTrue(r["ok"], r)
        self.assertFalse(self.ask({"op": "lc_promote", "ep": self.ep + 1, "next": "ab" * 32})["promoted"])
        self.assertTrue(self.ask({"op": "lc_promote", "ep": self.ep + 1, "next": r["next"]})["promoted"])

    def test_the_check_has_a_cap_for_everyone_together(self):
        body = logchain.parse(self.path.read_bytes().split(b"\n")[-2])
        self.k.signer.checks.clear()
        with mock.patch.object(gatesign, "CHECK_ALL_PER_MIN", 3):
            got = []
            for pid in (CLI, CLI + 1, CLI + 2, CLI + 3):
                self.pid = pid
                got.append(self.ask({"op": "lc_check", "data": {"bodies": [body]}}).get("why"))
        self.assertEqual(got[-1], "cap")


from test_0112_cuentas_tpm_espera import _Waiting  # noqa: E402


class TheKeysRecordAfterALateCheck(_Waiting):
    """What the sealed state says about the keys and only counts once it is checked comes back when the check comes
    after the start (the TPM not answering at first), and stays on disk."""
    KEYS = {"held": True, "witness": "aa" * 32, "node": "bb" * 32, "x25519": "cc" * 32, "lc": [5, 77],
            "witnesses": {"dd" * 32: "ee" * 32}, "pause": {"since": 1, "until": 9999999999}}

    def _with_keys(self):
        self.start()
        self.k.auth["keys"] = dict(self.KEYS)
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        tpmseal._keys.clear()
        self.net.down = True
        self.start()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.assertEqual(set(self.k.auth["keys"]), {"held", "witness", "node", "x25519"})

    def test_they_come_back_with_the_check_and_stay_on_disk(self):
        self._with_keys()
        self._back()
        self.assertEqual(self.k.auth_seal, "ok")
        self.assertEqual(self.k.auth["keys"], self.KEYS)
        self.assertTrue(self.k._persist_auth())
        tpmseal._keys.clear()
        verdict, body = tpmseal.state_open(selfprotect.GATE_SEAL, json.loads(
            (config.state_dir() / "gate-auth.json").read_text()))
        self.assertEqual(verdict, "ok")
        for name in ("lc", "witnesses", "pause"):
            self.assertEqual(body["keys"][name], self.KEYS[name], name)

    def test_what_the_gate_noted_meanwhile_wins(self):
        self._with_keys()
        self.k.auth["keys"]["lc"] = [9, 1]
        self.k.auth["keys"]["witnesses"] = {"ff" * 32: "11" * 32, "dd" * 32: "22" * 32}
        self._back()
        self.assertEqual(self.k.auth["keys"]["lc"], [9, 1])
        self.assertEqual(self.k.auth["keys"]["witnesses"], {"dd" * 32: "22" * 32, "ff" * 32: "11" * 32})
        self.assertEqual(self.k.auth["keys"]["pause"], self.KEYS["pause"])


if __name__ == "__main__":
    unittest.main()
