"""0.1.2 · lim-confianza, L3-3: un NAS comprometido ya no retiene las revocaciones, el relevo verifica lo que publica la
autoridad, y un jurado no se inventa las estadísticas de su `beacon_here`.

  · revocaciones por una segunda vía (el relevo, firmada por la maestra), con caducidad: desde que un host ve una lista
    con fecha, sin una lista vigente los canales delegados esperan (el rol «timestamp» de TUF);
  · las estadísticas de un `beacon_here` se recalculan de sus intervalos (no se creen) y van comprometidas de antemano
    en el latido del jurado (raíz de Merkle con hora del relevo): no se fabrican después de abrirse el caso.
Lo del relevo (Worker) se prueba con node --test (tools/network-worker/test/trust.test.mjs).
"""
import os

os.environ["ARX_LANG"] = "es"

import importlib.util  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import consensus  # noqa: E402
from arx.modules import response, vaccines  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "arx_feed_l33", os.path.join(os.path.dirname(__file__), "..", "tools", "vaccines", "feed.py"))
feed = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(feed)

NOW = datetime(2026, 12, 15, 9, 0, tzinfo=timezone.utc)
MASTER = bytes(range(32))
MASTER_PUB = feed.ed25519.public_key(MASTER).hex()
NAS = b"n" * 32
NAS_PUB = feed.ed25519.public_key(NAS).hex()


def decoy_v(vid, addrs, now=NOW):
    return {"id": vid, "version": int(now.timestamp()), "description": "señuelo", "attack": [],
            "iocs": {"ips": addrs, "sha256": []}, "expires": (now + timedelta(hours=48)).isoformat(timespec="seconds"),
            "rollout": 100}


class _Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        self.records = []
        for obj, name, value in ((vaccines, "_host_samples", lambda: []), (vaccines, "_host_bucket", lambda vid: 0),
                                 (vaccines, "_legit_sources", lambda: (set(), [])),
                                 (response, "record", self.records.append)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        vaccines._reset_index()
        self.addCleanup(vaccines._reset_index)

    def outer(self, vs, serial=1, revocations=None, now=NOW):
        deleg = feed.delegate(MASTER, NAS_PUB, 30, 1, now=now - timedelta(days=1))
        body = {"kind": "decoy-feed", "serial": serial, "issued": now.isoformat(timespec="seconds"), "vaccines": vs}
        out = {"delegation": deleg, "feed": consensus.seal(body, NAS)}
        if revocations is not None:
            out["revocations"] = revocations
        return out

    def decoy(self, outer, now=NOW):
        raw = json.dumps(outer).encode()
        return vaccines.update_decoy(fetch=lambda url: raw, pubkey=MASTER_PUB, cfg={}, now=now)

    def relay(self, sealed, now=NOW):
        raw = json.dumps(sealed).encode()
        return vaccines.update_revocations(fetch=lambda url: raw, pubkey=MASTER_PUB, cfg={}, now=now)


class SecondPath(_Base):
    def test_a_nas_that_withholds_the_revocation_loses_to_the_relay(self):
        """El NAS (comprometido) sigue sirviendo paquetes con la llave delegada SIN la revocación; la maestra la publicó
        en el relevo: el host la recibe por ahí y el paquete del NAS deja de valer."""
        out = self.decoy(self.outer([decoy_v("decoy.a.1", ["185.220.0.1"])]))
        self.assertTrue(out.get("ok"), out)
        revoked = feed.revocations(MASTER, decoy_revoked=[NAS_PUB], now=NOW)
        self.assertTrue(self.relay(revoked)["ok"])
        st = vaccines._load()
        self.assertIn(NAS_PUB, st["decoy_revoked"])
        self.assertNotIn("decoy.a.1", st.get("applied") or {})
        out = self.decoy(self.outer([decoy_v("decoy.b.1", ["185.220.0.2"])], serial=2))
        self.assertFalse(out.get("ok"))

    def test_only_the_master_and_never_backwards(self):
        newer = feed.revocations(MASTER, decoy_revoked=[NAS_PUB], now=NOW)
        self.relay(newer)
        older = consensus.seal({"kind": "revocations", "serial": 0, "issued": NOW.isoformat(), "decoy_revoked": [],
                                "network_revoked": [], "revoked": []}, MASTER)
        self.relay(older)
        self.assertEqual(vaccines._load()["revocations_serial"], 1)
        forged = feed.revocations(NAS, decoy_revoked=[], now=NOW)   # firmada por quien no es la maestra
        before = vaccines._load()
        self.relay(forged)
        self.assertEqual(vaccines._load()["revocations_serial"], before["revocations_serial"])

    def test_the_relay_down_changes_nothing(self):
        out = vaccines.update_revocations(fetch=lambda url: (_ for _ in ()).throw(OSError("down")),
                                          pubkey=MASTER_PUB, cfg={}, now=NOW)
        self.assertFalse(out["ok"])


class Freshness(_Base):
    def test_an_expired_list_pauses_the_delegated_channels_once_one_with_a_date_was_seen(self):
        lst = feed.revocations(MASTER, now=NOW, valid_days=14)
        self.assertTrue(self.relay(lst)["ok"])
        ok = self.decoy(self.outer([decoy_v("decoy.a.1", ["185.220.0.1"])]), now=NOW + timedelta(days=1))
        self.assertTrue(ok.get("ok"), ok)
        later = NOW + timedelta(days=15)   # nadie renovó la lista (NAS y relevo retenidos, o el Mac apagado)
        out = self.decoy(self.outer([decoy_v("decoy.b.1", ["185.220.0.2"])], serial=2, now=later), now=later)
        self.assertFalse(out["ok"])
        self.assertTrue("expired" in out["reason"] or "venci" in out["reason"], out["reason"])
        n = len([r for r in self.records if "revocations_stale" in str(r.get("fp_key"))])
        self.decoy(self.outer([decoy_v("decoy.c.1", ["185.220.0.3"])], serial=3, now=later), now=later)
        self.assertEqual(len([r for r in self.records if "revocations_stale" in str(r.get("fp_key"))]), n)   # una vez
        fresh = feed.revocations(MASTER, previous=lst, now=later, valid_days=14)
        self.relay(fresh, now=later)
        out = self.decoy(self.outer([decoy_v("decoy.d.1", ["185.220.0.4"])], serial=4, now=later), now=later)
        self.assertTrue(out.get("ok"), out)

    def test_without_ever_seeing_a_dated_list_nothing_changes(self):
        """Compatibilidad: mientras la maestra no publique listas con fecha, todo sigue como en 0.1.2 sin L3-3."""
        later = NOW + timedelta(days=40)
        out = self.decoy(self.outer([decoy_v("decoy.a.1", ["185.220.0.1"])], now=later), now=later)
        self.assertTrue(out.get("ok"), out)

    def test_a_newer_list_without_a_date_does_not_lower_the_ratchet(self):
        dated = feed.revocations(MASTER, now=NOW, valid_days=3)
        self.relay(dated)
        undated = feed.revocations(MASTER, previous=dated, now=NOW + timedelta(days=1), valid_days=None)
        self.relay(undated, now=NOW + timedelta(days=1))
        later = NOW + timedelta(days=5)
        self.assertIsNotNone(vaccines.revocations_stale(vaccines._load(), later))


class ProducerTool(unittest.TestCase):
    def test_the_list_expires_and_the_relay_request_is_signed_by_the_master(self):
        lst = feed.revocations(MASTER, now=NOW, valid_days=14)
        body = consensus.unseal(lst, MASTER_PUB)
        self.assertEqual(body["expires"], (NOW + timedelta(days=14)).isoformat(timespec="seconds"))
        req = feed.publish_request(MASTER, lst, "prod", now=NOW)
        self.assertEqual(req["node"], MASTER_PUB)
        obj = consensus.unseal({"payload": req["payload"], "sig": req["sig"]}, MASTER_PUB)
        self.assertEqual((obj["ctx"], obj["net"], obj["node"]), ("arx-revocations-v1", "prod", MASTER_PUB))
        self.assertEqual(obj["revocations"], lst)
        with self.assertRaises(ValueError):
            feed.publish_request(NAS, lst)   # otra llave no sube la lista de la maestra
        with self.assertRaises(ValueError):
            feed.revocations(MASTER, now=NOW, valid_days=90)


if __name__ == "__main__":
    unittest.main()


class VerifiableBeaconEvidence(unittest.TestCase):
    """Las estadísticas de un beacon_here salen de su serie, y la serie de un compromiso hecho antes del caso."""

    def setUp(self):
        from arx import beaconstats, jury
        self.bs, self.jury = beaconstats, jury
        self.minutes = list(range(0, 200, 5))
        self.ev = {"period": 300, "beats": 40, "coherence": 1.0, "madm": 0.0, "minutes": self.minutes, "t0": 29_000_000}

    def test_invented_numbers_do_not_pass(self):
        self.assertTrue(self.jury.beacon_evidence_ok(self.ev, 300))
        bare = {k: self.ev[k] for k in ("period", "beats", "coherence", "madm")}
        self.assertFalse(self.jury.beacon_evidence_ok(bare, 300))                     # sin serie: nada
        self.assertFalse(self.jury.beacon_evidence_ok({**self.ev, "coherence": 0.95}))  # no sale de la serie
        import random
        rnd = random.Random(7)
        noisy, t = [0], 0
        for _ in range(39):
            t += rnd.randint(2, 30)
            noisy.append(t)
        got = self.bs.recompute(noisy)
        fake = {"period": got["period"], "beats": 40, "coherence": got["coherence"], "madm": got["madm"],
                "minutes": noisy, "t0": 1}
        self.assertFalse(self.jury.beacon_evidence_ok(fake))   # una serie que no late, por mucho que se declare

    def test_merkle_proofs_open_exactly_one_leaf(self):
        leaves = [self.bs.obs_leaf("ab" * 32, f"203.0.113.{i}", 443, 1, self.minutes) for i in range(7)]
        root = self.bs.merkle_root(leaves).hex()
        for i in range(7):
            proof = self.bs.merkle_proof(leaves, i)
            self.assertTrue(self.bs.merkle_verify(leaves[i], i, 7, proof, root))
            self.assertFalse(self.bs.merkle_verify(leaves[i], (i + 1) % 7, 7, proof, root))
        self.assertFalse(self.bs.merkle_verify(leaves[0], 0, 7, self.bs.merkle_proof(leaves, 1), root))

    def test_a_juror_commits_its_series_and_opens_it_later(self):
        from arx.modules import beacon
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d}):
            with beacon._lock:
                saved = dict(beacon._series)
                beacon._series.clear()
                beacon._series[("out", 1000, None, "198.51.100.9", 443)] = {"m": [29_000_000 + m for m in self.minutes],
                                                                             "c": [1] * 40}
            self.addCleanup(lambda: (beacon._series.clear(), beacon._series.update(saved)))
            secret = b"s" * 32
            root = beacon.obs_commit(secret, 1_800_000_000)
            self.assertTrue(root)
            opened = beacon.obs_opening("198.51.100.9", 443, 1_800_000_100, secret)
            self.assertTrue(self.jury.beacon_evidence_ok(opened, 300))
            self.assertTrue(self.jury.obs_opens(opened, "198.51.100.9", 443, root))
            self.assertFalse(self.jury.obs_opens(opened, "198.51.100.10", 443, root))   # otra IP: otra hoja
            self.assertIsNone(beacon.obs_opening("198.51.100.9", 443, 1_799_999_999, secret))   # nada antes
