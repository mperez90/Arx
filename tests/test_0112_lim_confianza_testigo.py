"""0.1.2 · lim-confianza, L3-2: lo anterior a emparejar un testigo ya no se puede reescribir sin que se note.

Antes: el sello del registro era un HMAC con una llave que avanza; solo quien guardaba una llave anterior (el testigo,
al emparejar, o `arx log anchor`) podía comprobarlo. Lo escrito antes de emparejar lo reescribía un root sin aviso.
Ahora la cadena nace con un sello PÚBLICO: una llave Ed25519 que avanza con cada época activa y firma su cierre. Con la
pública de la primera línea (que sale fuera desde el primer minuto: ancla externa, testigo, canal) se verifica todo lo
cerrado sin ningún secreto; un root posterior no tiene las llaves viejas.
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, ed25519  # noqa: E402
from arx.modules import logchain, response  # noqa: E402

T0 = 1_780_000_000.0
H = logchain.EPOCH_S


class PublicSeal(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"])
        self.log = response._incidents_path()
        logchain._queue.clear()
        config.degrade_when_unwritable(False)
        # el estado de «disco lleno» de config es del proceso: otra prueba de la suite puede dejarlo puesto, y con él la
        # llave no avanza (04-A1) ni se cierran épocas
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)

    def add(self, detail, now):
        return logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": detail}, now=now)

    def rows(self):
        with open(self.log, "rb") as f:
            return [json.loads(x) for x in f.read().splitlines()]

    def write_rows(self, rows):
        with open(self.log, "wb") as f:
            f.write(b"".join(logchain._line_bytes(r) for r in rows))

    def history(self):
        """Tres épocas con líneas y sus cierres."""
        self.add("a", T0)
        self.add("b", T0 + 10)
        logchain.tick(T0 + H + 1, self.log)       # cierra la época 0 (certificado)
        self.add("c", T0 + H + 20)
        logchain.tick(T0 + 2 * H + 2, self.log)   # cierra la época 1
        self.add("d", T0 + 2 * H + 30)
        return logchain.public_anchor()

    def test_genesis_carries_the_public_key_and_epochs_are_certified(self):
        anchor = self.history()
        rows = self.rows()
        self.assertEqual(rows[0][logchain.FIELD]["pk"], anchor["pk0"])
        certs = [r for r in rows if r.get("kind") == "log_epoch"]
        self.assertEqual(len(certs), 2)
        rep = logchain.verify_public(self.log, anchor["pk0"])
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["from_seq"], 0)
        self.assertEqual(rep["certified_to"], rows.index(certs[-1]))
        self.assertEqual(rep["after"], 1)          # «d»: aún en la época abierta (solo HMAC hasta que cierre)

    def test_idle_epochs_do_not_write_lines(self):
        self.add("a", T0)
        logchain.tick(T0 + H + 1, self.log)
        n = len(self.rows())
        for i in range(2, 6):
            logchain.tick(T0 + i * H + 1, self.log)
        self.assertEqual(len(self.rows()), n)

    def test_root_later_cannot_rewrite_certified_lines(self):
        """El atacante tiene la llave de AHORA (sello HMAC y sello público) y reescribe «a», rehace la cadena de
        cabezas y vuelve a firmar los certificados con lo que tiene: no verifica con la pública de la genesis."""
        anchor = self.history()
        sign = logchain._read_sign()
        rows = self.rows()
        rows[1]["detail"] = "nothing happened"
        prev = rows[0]
        for r in rows[1:]:
            r[logchain.FIELD]["prev"] = logchain.head_of(prev)
            if r.get("kind") == "log_epoch":
                c = r["cert"]
                c["head"] = logchain.head_of(prev)
                c["sig"] = ed25519.sign(sign[1], logchain.epoch_statement(anchor["id"], c["seq"], c["head"], c["ep"],
                                                                            c["next"], c["keep"])).hex()
            prev = r
        self.write_rows(rows)
        rep = logchain.verify_public(self.log, anchor["pk0"])
        self.assertFalse(rep["ok"])
        self.assertIn("firma", rep["why"])

    def test_a_new_chain_from_scratch_does_not_match_the_published_key(self):
        anchor = self.history()
        for name in ("logchain.json", "logchain.key", "logchain.sign"):
            os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], name))
        os.unlink(self.log)
        self.add("clean history", T0 + 3 * H)
        logchain.tick(T0 + 4 * H + 1, self.log)
        rep = logchain.verify_public(self.log, anchor["pk0"])
        self.assertFalse(rep["ok"])
        self.assertIn("public key", rep["why"])

    def test_chain_from_before_012_starts_its_public_seal(self):
        self.add("old", T0)
        st = logchain._load_state()
        for k in ("pk0", "pk0_seq", "pk0_head", "cert_seq"):
            st.pop(k, None)
        logchain._save_state(st)
        os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], "logchain.sign"))
        rows = self.rows()
        rows[0][logchain.FIELD].pop("pk")   # como una cadena de 0.1.1 (el sello público no mira el HMAC)
        self.write_rows(rows)
        st = logchain._load_state()
        st["head"], st["size"] = logchain.head_of(rows[0]), os.path.getsize(self.log)
        logchain._save_state(st)
        self.add("old 2", T0 + 5)
        logchain.tick(T0 + H + 1, self.log)
        anchor = logchain.public_anchor()
        self.assertTrue(anchor.get("pk0"))
        self.add("new", T0 + H + 10)
        logchain.tick(T0 + 2 * H + 1, self.log)
        rep = logchain.verify_public(self.log, anchor["pk0"])
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["restarts"], 0)

    def test_deleted_seal_key_is_critical_and_old_part_still_verifies(self):
        """Revisión C1: un tramo nuevo a media cadena ya no es «ok» (lo de después no lo prueba pk0); lo de antes, sí."""
        anchor = self.history()
        os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], "logchain.sign"))
        logchain.tick(T0 + 3 * H + 3, self.log)
        rows = self.rows()
        self.assertTrue(any(r.get("fp_key") == "log_seal_restart" and r.get("sev") == "crit" for r in rows))
        self.assertEqual(logchain.public_anchor()["pk0"], anchor["pk0"])   # la pública publicada no cambia
        rep = logchain.verify_public(self.log, anchor["pk0"])
        self.assertFalse(rep["ok"], rep)
        self.assertEqual(rep["restarts"], 1)
        self.assertEqual(rep["certs_ok"], 2)        # lo certificado antes del corte sigue verificando con pk0

    def test_cut_between_announcing_and_erasing_the_key(self):
        """Corte justo después de guardar la llave siguiente y antes de escribir el certificado: se descarta y la
        cadena sigue verificable."""
        self.add("a", T0)
        ep, seed, _ = logchain._read_sign()
        logchain._write_sign(ep, seed, b"\x01" * 32)   # «siguiente» guardada, certificado nunca escrito
        self.add("b", T0 + 5)
        self.assertIsNone(logchain._read_sign()[2])
        logchain.tick(T0 + H + 1, self.log)
        self.assertTrue(logchain.verify_public(self.log, logchain.public_anchor()["pk0"])["ok"])

    def test_old_key_is_erased_after_its_certificate(self):
        self.add("a", T0)
        _ep, seed0, _ = logchain._read_sign()
        logchain.tick(T0 + H + 1, self.log)
        _ep1, seed1, nxt = logchain._read_sign()
        self.assertNotEqual(seed0, seed1)
        self.assertIsNone(nxt)
        with open(os.path.join(os.environ["ARX_STATE_DIR"], "logchain.sign"), "rb") as f:
            self.assertNotIn(seed0, f.read())


if __name__ == "__main__":
    unittest.main()


class ExternalAnchorAndLatePairing(unittest.TestCase):
    """La pública inicial sale al relevo desde el primer minuto, y un testigo emparejado tarde comprueba con ella la
    historia de antes de conocer al servidor."""

    def setUp(self):
        from pathlib import Path

        from arx.modules import witness_server as ws
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = Path(d)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c"), ("ARX_WITNESS_DIR", "w")):
            os.environ[k] = str(self.d / sub)
            (self.d / sub).mkdir()
        self.addCleanup(os.environ.pop, "ARX_WITNESS_DIR", None)
        self.log = response._incidents_path()
        self.ws = ws
        # el estado de «disco lleno» de config es del proceso: otra prueba de la suite puede dejarlo puesto, y con él la
        # llave no avanza (04-A1) ni se cierran épocas
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)
        self.alerts = []
        self.w = ws.Witness(self.d / "w", notify_fn=self.alerts.append, quiet=True)
        self.relay = {}

    def post(self, url, body):
        """El relevo, como lo hace el Worker: abre el sobre y guarda la genesis una vez."""
        from arx import consensus
        obj = consensus.unseal({"payload": body["payload"], "sig": body["sig"]}, body["node"])
        self.assertIsNotNone(obj)
        self.assertTrue(url.endswith("/anchor"))
        if obj["kind"] == "genesis":
            cur = self.relay.get(obj["chain"])
            if cur and cur["pk0"] != obj["pk"]:
                return 409, {"error": "conflict"}
            self.relay.setdefault(obj["chain"], {"pk0": obj["pk"], "rx_at": obj["at"], "points": []})
        else:
            self.relay[obj["chain"]]["points"].append((obj["seq"], obj["head"]))
        return 200, {"ok": True, "rx_at": obj["at"]}

    def history(self):
        logchain.append(self.log, {"kind": "incident", "sev": "high", "detail": "intrusion"}, now=T0)
        logchain.tick(T0 + H + 1, self.log)
        logchain.append(self.log, {"kind": "incident", "sev": "low", "detail": "more"}, now=T0 + H + 9)
        logchain.tick(T0 + 2 * H + 1, self.log)

    def test_genesis_then_checkpoints_reach_the_relay(self):
        from arx.modules import extanchor
        self.history()
        self.assertTrue(extanchor.due({}, now=T0 + 2 * H + 5))
        r = extanchor.publish({}, now=T0 + 2 * H + 5, post=self.post)
        self.assertEqual((r["ok"], r["kind"]), (True, "genesis"))
        chain = logchain.public_anchor()["id"]
        self.assertEqual(self.relay[chain]["pk0"], logchain.public_anchor()["pk0"])
        self.assertTrue(extanchor.status({})["anchored"])
        r = extanchor.publish({}, now=T0 + 2 * H + 6, post=self.post)
        self.assertEqual(r["kind"], "checkpoint")
        self.assertFalse(extanchor.due({}, now=T0 + 2 * H + 60))   # el siguiente punto, dentro de 6 h

    def test_relay_down_backs_off_and_off_switch(self):
        from arx.modules import extanchor
        self.history()
        r = extanchor.publish({}, now=T0, post=lambda url, body: (503, {"error": "down"}))
        self.assertFalse(r["ok"])
        self.assertFalse(extanchor.due({}, now=T0 + 10))
        self.assertTrue(extanchor.due({}, now=T0 + 3600))
        self.assertFalse(extanchor.due({"log": {"public_anchor": False}}, now=T0 + 3600))

    def _pair_body(self):
        from arx.modules import witness
        code = self.ws.new_code(self.d / "w")
        sec = witness.secret()
        pub = witness.public_hex(sec)
        certs = logchain.cert_skeleton()
        body = {"code": code, "pub": pub, "host": "srv", "anchor": logchain.anchor(), "interval": 60,
                "public": logchain.public_anchor(), "certs": certs, "certs_total": len(certs),
                "cert_last": certs[-1] if certs else None}
        body["proof"] = ed25519.sign(sec, witness.pair_message(code, pub)).hex()
        return body

    def test_late_witness_verifies_the_history_before_pairing(self):
        self.history()
        status, out = self.w.pair(json.loads(json.dumps(self._pair_body())), "192.0.2.1")
        self.assertEqual(status, 200, out)
        pub = self.w.agents[out["agent"]]["public"]
        self.assertTrue(pub["ok"])
        self.assertTrue(pub["from_start"])
        self.assertIsNotNone(pub["certified_to"])
        self.assertFalse(any("rewritten" in a for a in self.alerts))

    def test_late_witness_sees_a_history_rewritten_before_pairing(self):
        """Root, antes de emparejar, reescribe una línea certificada y vuelve a firmar el certificado con la llave de
        ahora: el testigo, con la pública inicial, no lo acepta y avisa en crítico."""
        self.history()
        body = self._pair_body()
        sign = logchain._read_sign()
        c = body["certs"][0]
        c["head"] = "00" * 32
        c["sig"] = ed25519.sign(sign[1], logchain.epoch_statement(body["public"]["id"], c["seq"], c["head"], c["ep"],
                                                                    c["next"], c["keep"])).hex()
        status, out = self.w.pair(json.loads(json.dumps(body)), "192.0.2.1")
        self.assertEqual(status, 200)
        self.assertFalse(self.w.agents[out["agent"]]["public"]["ok"])
        self.assertTrue(any("rewritten" in a or "reescribi" in a for a in self.alerts), self.alerts)

    def test_late_witness_compares_with_the_relay(self):
        self.history()
        self.w.anchor_fetch = lambda chain: {"pk0": "ab" * 32, "rx_at": T0}   # el relevo recibió OTRA al empezar
        status, out = self.w.pair(json.loads(json.dumps(self._pair_body())), "192.0.2.1")
        self.assertEqual(status, 200)
        self.assertIs(self.w.agents[out["agent"]]["public"]["published"], False)
        self.assertTrue(any("relay" in a or "relevo" in a for a in self.alerts), self.alerts)
