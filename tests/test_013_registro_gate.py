"""0.1.3 · the per-line keys of the log (fsseal) when they live with the gate: it seals, it notes the confirmation, it is
relieved half way, and its keys are replaced with the epoch's one."""
import json
import os
import sys
import time
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import test_0112_gatesign as base  # noqa: E402
from arx import config, consensus  # noqa: E402
from arx.modules import gatesign, logchain, witness  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

F = logchain.FIELD


class TheGateHoldsTheLineKeys(base._Signed):
    def setUp(self):
        super().setUp()
        self.pid = base.GUARD
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"

    def add(self, n):
        logchain.append(self.path, {"kind": "incident", "sev": "low", "n": n})

    def rows(self):
        return [json.loads(x) for x in self.path.read_bytes().splitlines()]

    def info(self):
        return logchain._gate_state(fresh=True)["fs"]

    def relieve(self):
        """Otro gate con los mismos ficheros: lo que sabía el de antes y no guardó no está."""
        self.k.signer.close()
        self.k.signer = gatesign.Signer(self.k)
        logchain._gate_changed()

    def request(self, n):
        st, k = logchain._load_state(), logchain._read_key()
        return {"ep": k[0], "seq": st["seq"], "head": st["head"], "kd2": st.get("kd2"), "id": st["id"],
                "items": [[{"kind": "incident", "sev": "low", "n": n}, None]]}

    def good(self, anchor=None):
        with mock.patch.object(gatesign, "_HELD", [False]):
            rep = logchain.verify(self.path, anchor_key=anchor)
        self.assertTrue(rep["ok"], rep["problems"])
        return rep

    def test_each_line_has_its_seal_and_the_process_never_sees_a_key(self):
        with mock.patch.object(logchain, "_tree_seal", wraps=logchain._tree_seal) as seal:
            for n in range(4):
                self.add(n)
        self.assertTrue(seal.called)
        self.assertTrue(all(isinstance(r[F].get("fs"), str) for r in self.rows()))
        self.assertLessEqual(set(self.info()), {"n", "tid", "cid", "seq", "head", "count", "last", "heads", "off", "lost"})
        self.good()

    def test_the_seal_is_given_after_the_leaf_is_spent(self):
        self.add(0)
        seen = []
        real = logchain._tree_write
        with mock.patch.object(logchain, "_tree_write",
                               side_effect=lambda *a, **k: (real(*a, **k), seen.append(self.path.stat().st_size))[0]):
            size = self.path.stat().st_size
            self.add(1)
        self.assertEqual(seen, [size])                       # una escritura del árbol, y antes que la línea

    def test_a_clean_stop_is_noted_by_the_gate_once(self):
        self.add(0)
        self.assertGreater(self.info()["count"], 0)
        self.assertTrue(logchain.confirm())
        self.assertEqual(self.info()["count"], 0)
        self.assertFalse(logchain.confirm())
        self.add(1)
        self.good()

    def test_the_gate_that_takes_over_repeats_the_same_seal_and_gives_no_other(self):
        self.add(0)
        body = self.request(1)
        first = gatesign.ask("lc_seal", body=body)
        n = self.info()["n"]
        self.relieve()                                        # la respuesta no llegó a escribirse y el gate es otro
        self.assertEqual(gatesign.ask("lc_seal", body=body)["chains"], first["chains"])
        self.assertEqual(self.info()["n"], n)
        with self.assertRaises(gatesign.Unavailable):
            gatesign.ask("lc_seal", body=self.request(2))
        self.add(3)                                           # la siguiente dice lo que no llegó, y sigue
        self.assertEqual([r["kind"] for r in self.rows()][-2:], ["log_seal_gap", "incident"])
        self.assertEqual(self.good()["problems"], [])

    def test_the_log_goes_on_through_a_relief_at_any_point(self):
        for n in range(6):
            self.add(n)
            self.relieve()
        self.assertEqual([r["n"] for r in self.rows() if r["kind"] == "incident"], list(range(6)))
        self.assertNotIn("log_seal_gap", [r["kind"] for r in self.rows()])
        self.good()

    def test_the_stop_of_the_unit_seals_and_confirms_too(self):
        self.add(0)
        self.pid = base.STOP
        gatesign.ask("lc_state")
        self.assertTrue(gatesign.ask("lc_seal", body={**self.request(0), "items": []})["ok"])
        self.pid = base.GUARD
        self.assertEqual(self.info()["count"], 0)

    def test_the_line_is_written_once_when_the_gate_goes_quiet_after_it(self):
        """El certificado de la época ya está escrito y el gate no llega a promover la llave: quien manda la línea no la
        repite, y la promueve la escritura siguiente."""
        real, quiet = gatesign.ask, []

        def ask(op, *a, **k):
            if op == "lc_promote" and not quiet:
                quiet.append(op)
                raise gatesign.Unavailable("quiet")
            return real(op, *a, **k)

        t = [time.time()]
        with mock.patch.object(logchain.time, "time", lambda: t[0]), mock.patch.object(gatesign, "ask", ask):
            for n in range(6):
                logchain.append(self.path, {"kind": "incident", "sev": "high", "n": n})
                if len(quiet) == 1:
                    quiet.append(n)
                    self.relieve()
                t[0] += logchain.LINE_EPOCH_S + logchain.HOT_EPOCH_S + 1
        self.assertEqual(len(quiet), 2)
        self.assertEqual([r["n"] for r in self.rows() if r["kind"] == "incident"], list(range(6)))
        self.assertIn("log_epoch", [r["kind"] for r in self.rows()])
        self.good()

    def test_a_guardian_of_the_earlier_version_gets_the_seal_it_knows(self):
        """No dice su cadena (`id`): no espera las llaves por línea, y no se gasta ninguna."""
        self.add(0)
        n, body = self.info()["n"], self.request(1)
        out = gatesign.ask("lc_seal", body={k: v for k, v in body.items() if k != "id"})
        self.assertEqual(self.info()["n"], n)
        self.assertNotIn("fs", out["chains"][0])
        self.assertIn("mac", out["chains"][0])


class ItsKeysAreReplacedWithTheEpochOne(base._Signed):
    def setUp(self):
        super().setUp()
        self.path = Path(os.environ["ARX_STATE_DIR"]) / "incidents.jsonl"
        with mock.patch.object(gatesign, "_HELD", [False]):     # `arx setup`, antes del servicio y del gate
            for i in range(3):
                logchain.append(self.path, {"kind": "incident", "sev": "low", "n": i})
            self.old = logchain.anchor()
        self.pid = base.GUARD

    def test_a_new_tree_that_the_first_one_vouches_for(self):
        self.assertTrue(self.old.get("fs"))
        before = logchain._tree_read()[0]
        t = time.time()
        with mock.patch.object(logchain.time, "time", lambda: t + 1):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        after = logchain._tree_read()[0]
        self.assertNotEqual(after.tid, before.tid)
        new = logchain.anchor()
        with mock.patch.object(logchain.time, "time", lambda: t + 30):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 4})
        kinds = [json.loads(x)["kind"] for x in self.path.read_bytes().splitlines()]
        self.assertEqual(kinds.count("log_rekey"), 1)
        with mock.patch.object(gatesign, "_HELD", [False]):
            for a in (self.old, new):
                rep = logchain.verify(self.path, anchor_key=logchain.parse_anchor(logchain.format_anchor(a)))
                self.assertTrue(rep["ok"], rep["problems"])
        raw = self.path.read_bytes()
        self.path.write_bytes(raw.replace(b'"n": 4', b'"n": 5'))
        with mock.patch.object(gatesign, "_HELD", [False]):
            self.assertFalse(logchain.verify(self.path, anchor_key=logchain.parse_anchor(logchain.format_anchor(new)))["ok"])

    def test_the_witness_checks_each_line_before_and_after(self):
        """Tiene el árbol de antes; el nuevo llega en el mismo latido que la línea que lo empieza, y vale desde ella."""
        base_dir, url = Path(self.tmp) / "w", "https://w.example:8445"
        w = ws.Witness(base_dir, notify_fn=lambda t: None, quiet=True)
        pub = self.k.signer.pub(gatesign.WITNESS)
        aid = witness.agent_id(pub)
        w.agents[aid] = {"id": aid, "pub": pub, "host": "h", "chain": {
            **{k: self.old[k] for k in ("id", "seq", "head", "ep", "key")}, "key_ep": self.old["ep"],
            "anchor": witness._plain_anchor(self.old)}, "hseq": 0, "alerted": {}, "last": {}, "status": "ok",
            "copy_lines": 0}
        config.save_config({"witness": {"targets": [{"url": url, "pin": "ab" * 32}]}})
        witness._update_target(url, rekey=True, fs1=True)
        sec = self.k.signer.seed(gatesign.WITNESS)
        t = [time.time()]

        def send(hseq, last, change=None, **extra):
            lines = [x.decode() for x in self.path.read_bytes().splitlines()
                     if json.loads(x).get(F, {}).get("seq", -1) > last]
            if change:
                lines = [x.replace(*change) for x in lines]
            b = {**self.beat(), "agent": aid, "hseq": hseq, "entries": lines, "chain": logchain.head(), **extra}
            return w.beat({"agent": aid, "sealed": consensus.seal(b, sec)})
        with mock.patch.object(logchain.time, "time", lambda: t[0]):
            status, out = send(1, self.old["seq"], fs={**self.old["fs"], "id": self.old["id"]})
            self.assertEqual((status, out["ack"].get("fs")), (200, self.old["fs"]["tid"]), out)
            witness._update_target(url, wfs=self.old["fs"]["tid"])
            for n in (3, 4):
                t[0] += 1
                logchain.append(self.path, {"kind": "incident", "sev": "low", "n": n})
            head = logchain.head()
            fs = witness.fs_anchor(url, head)
            self.assertNotEqual(fs["tid"], self.old["fs"]["tid"])
            status, out = send(2, self.old["seq"], fs=fs,
                               anchor={**witness._plain_anchor(logchain.anchor()), "rekey": True})
            self.assertEqual((status, out["ack"].get("fs")), (200, fs["tid"]), out)
            witness._update_target(url, wfs=fs["tid"], wrekey=out["ack"]["rekey_ep"])
            self.assertIsNone(witness.fs_anchor(url, logchain.head()))
            rep = w.verify_copy(aid)
            self.assertTrue(rep["ok"], rep["problems"])
            self.assertNotIn('"crit"', (base_dir / "events.jsonl").read_text())
            self.assertEqual(w.agents[aid]["chain"]["fs"]["tid"], fs["tid"])
            have = head["seq"]
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 5})
            send(3, have, change=('"n": 5', '"n": 6'))
        self.assertIn('"crit"', (base_dir / "events.jsonl").read_text())
