"""0.1.3 · the per-line keys of the log (fsseal) when they live with the gate: it seals, it notes the confirmation, it is
relieved half way, and its keys are replaced with the epoch's one."""
import errno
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
import test_013_registro_cadena as cadena  # noqa: E402
from arx import config, consensus  # noqa: E402
from arx.modules import gatesign, logchain, witness  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402

F = logchain.FIELD
Cut = cadena.Cut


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

    def cut(self, where):
        """The machine stops at `where`, and the gate that comes after only has the files."""
        real = {n: getattr(logchain, n) for n in ("_write_all", "_write_key", "_rekey")}
        wrote = []

        def stop(at):
            if where == at:
                raise Cut

        def write(fd, data):
            stop("before the line")
            real["_write_all"](fd, data)
            wrote.append(data)
            stop("after the line" if len(wrote) == 1 else "with the next line")

        def rekey(k):
            stop("after its state")
            out = real["_rekey"](k)
            stop("after the change")
            return out

        def key(*a, **k):
            if where == "between the two":
                raise OSError(errno.EIO, "x")        # in the gate: it answers that it could not
            return real["_write_key"](*a, **k)
        with mock.patch.multiple(logchain, _write_all=write, _rekey=rekey, _write_key=key):
            with self.assertRaises((Cut, gatesign.Unavailable)):
                logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.k.signer.close()
        self.k.signer = gatesign.Signer(self.k)
        logchain._gate_changed()

    WHERE = ("before the line", "after the line", "after its state", "between the two", "after the change",
             "with the next line")

    def goes_on(self, minute):
        t = time.time()
        for i in range(2):
            if minute:
                with mock.patch.object(logchain.time, "time", lambda i=i: t + i):
                    logchain.append(self.path, None)
        for i in range(4, 7):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": i})
        rows = [json.loads(x) for x in self.path.read_bytes().splitlines()]
        kinds = [r["kind"] for r in rows]
        self.assertNotIn("log_tamper", kinds)
        self.assertEqual([r["n"] for r in rows if r["kind"] == "incident" and r["n"] != 3], [0, 1, 2, 4, 5, 6])
        self.assertEqual(kinds.count("log_rekey"), 1)
        self.assertIs(logchain._gate_state(fresh=True)["rekey"], False)
        self.assertNotEqual(logchain._tree_read()[0].tid, self.old["fs"]["tid"])
        with mock.patch.object(gatesign, "_HELD", [False]):
            for a in (self.old, logchain.anchor(), None):
                rep = logchain.verify(self.path, anchor_key=logchain.parse_anchor(logchain.format_anchor(a)) if a else None)
                self.assertTrue(rep["ok"], rep["problems"])
        return kinds

    def again(self):
        self.doCleanups()
        self.setUp()

    def test_a_cut_at_any_point_of_the_change(self):
        for where in self.WHERE:
            for minute in (False, True):
                with self.subTest(where=where, minute=minute):
                    self.again()
                    self.cut(where)
                    self.goes_on(minute)

    def test_the_check_of_every_minute_makes_the_change(self):
        logchain.append(self.path, None)
        rows = [json.loads(x)["kind"] for x in self.path.read_bytes().splitlines()]
        self.assertEqual(rows, ["incident"] * 3 + ["log_rekey"])
        self.assertEqual(self.goes_on(True).count("log_rekey"), 1)

    def test_the_name_of_the_state_is_on_disk_before_the_change(self):
        order, sync, ask = [], logchain.config._fsync_dir, gatesign.ask
        with mock.patch.object(logchain.config, "_fsync_dir", side_effect=lambda d: (order.append(Path(d)), sync(d))[1]), \
                mock.patch.object(gatesign, "ask", side_effect=lambda op, **k: (order.append(op), ask(op, **k))[1]):
            logchain.append(self.path, None)
        self.assertEqual(order[order.index("lc_rekey") - 1], logchain._state_path().parent)

    def test_the_line_and_its_state_are_on_disk_before_the_change(self):
        seen, real = [], logchain._rekey

        def rekey(k):
            last = json.loads(self.path.read_bytes().splitlines()[-1])
            seen.append((last["kind"], last[F]["seq"], json.loads(logchain._state_path().read_bytes())["seq"]))
            return real(k)
        with mock.patch.object(logchain, "_rekey", rekey):
            logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.assertEqual(seen, [("log_rekey", 3, 3)])

    def test_the_gate_does_not_answer_after_the_line(self):
        """The entry is not written and whoever sends it knows; the change is completed later and said once."""
        real = gatesign.ask

        def ask(op, *a, **k):
            if op == "lc_rekey":
                raise gatesign.Unavailable("quiet")
            return real(op, *a, **k)
        with mock.patch.object(gatesign, "ask", ask):
            for _ in range(3):
                with self.assertRaises(gatesign.Unavailable):
                    logchain.append(self.path, {"kind": "incident", "sev": "low", "n": 3})
        self.goes_on(False)

    def test_a_gate_of_the_earlier_version(self):
        """It has no per-line keys and does not know this order: the line first and the change after it, all the same."""
        op, state = logchain.gate_op, logchain.gate_state

        def earlier_op(name, c):
            return op(name, {k: v for k, v in c.items() if k != "id"} if name == "lc_seal" else c)
        with mock.patch.object(gatesign, "_HELD", [False]), cadena.earlier():
            for p in (self.path, logchain._state_path(), logchain._tree_path(), logchain._key_path()):
                p.unlink()
            logchain._sign_path().unlink()
            for i in range(3):
                logchain.append(self.path, {"kind": "incident", "sev": "low", "n": i})
            self.old = logchain.anchor()
        logchain._gate_changed()
        with mock.patch.object(logchain, "gate_op", earlier_op), \
                mock.patch.object(logchain, "gate_state", lambda: {k: v for k, v in state().items() if k != "fs"}):
            self.cut("after its state")
            for i in (4, 5):
                logchain.append(self.path, {"kind": "incident", "sev": "low", "n": i})
        rows = [json.loads(x) for x in self.path.read_bytes().splitlines()]
        self.assertEqual([r.get("n", r["kind"]) for r in rows], [0, 1, 2, "log_rekey", 4, 5])
        self.assertFalse(any("fs" in r[F] for r in rows))
        with mock.patch.object(gatesign, "_HELD", [False]):
            for a in (self.old, logchain.anchor()):
                rep = logchain.verify(self.path, anchor_key=logchain.parse_anchor(logchain.format_anchor(a)))
                self.assertTrue(rep["ok"], rep["problems"])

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
