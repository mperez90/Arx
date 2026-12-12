"""rc12 · nodo verificado de punta a punta (sin la nube): el nodo manda su prueba cifrada para la autoridad dentro del
latido firmado; la autoridad la abre, la juzga y guarda solo lo derivado; la foto de elegibles lleva «v» solo para lo
verificado y sin más peso en el sorteo; un nodo que miente (firma falsa) no es elegible."""
import base64
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import attest, consensus, jury, sealbox  # noqa: E402
from arx.modules import peers  # noqa: E402

V = json.load(open(os.path.join(os.path.dirname(__file__), "vectors", "attest.json")))
NOW = float(V["beat_at"])


class _Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        env = {"ARX_CONFIG_DIR": os.path.join(self.tmp, "cfg"), "ARX_STATE_DIR": os.path.join(self.tmp, "state")}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        from arx import config
        config._dirs.clear()
        self.addCleanup(config._dirs.clear)
        self.cfg = {"network": {"participate": True, "net": "lab", "worker_url": "https://w.example/network/v1"}}
        self.sent = []
        self.secret, self.public = sealbox.x25519_keypair()

    def post(self, url, body):
        self.sent.append((url, body, consensus.unseal(body, body["node"])))
        return 200, {"ok": True}

    def with_key(self):
        st = peers._load()
        st["attest_key"] = self.public.hex()
        peers._save(st)


class NodeSide(_Isolated):
    def test_without_the_authority_key_nothing_is_asked_or_sent(self):
        probe = mock.Mock(return_value={"p": "gcp", "t": "x.y.z"})
        peers.beat(self.cfg, self.post, NOW, ai=True, fetch_att=probe)
        probe.assert_not_called()
        self.assertNotIn("attest", self.sent[-1][2])

    def test_the_proof_travels_sealed_for_the_authority_inside_the_signed_beat(self):
        self.with_key()
        att = {"p": "gcp", "t": V["gcp"]["ok"]}
        peers.beat(self.cfg, self.post, NOW, ai=True, fetch_att=lambda net, node, hint=None: att)
        beat = self.sent[-1][2]
        blob = base64.b64decode(beat["attest"])
        self.assertNotIn(b"eyJ", blob)                                    # ni rastro del token en claro
        aad = attest.attest_aad("lab", beat["node"], beat["at"])
        self.assertEqual(json.loads(sealbox.open_from(self.secret, blob, aad)), att)

    def test_off_means_off(self):
        self.with_key()
        self.cfg["network"]["attest"] = "off"
        probe = mock.Mock(return_value={"p": "gcp", "t": "x.y.z"})
        peers.beat(self.cfg, self.post, NOW, ai=True, fetch_att=probe)
        probe.assert_not_called()

    def test_a_server_without_a_cloud_proof_asks_again_only_daily(self):
        self.with_key()
        probe = mock.Mock(return_value=None)
        peers.beat(self.cfg, self.post, NOW, ai=True, fetch_att=probe)
        peers.beat(self.cfg, self.post, NOW + 3 * 3600, ai=True, fetch_att=probe)
        self.assertEqual(probe.call_count, 1)
        peers.beat(self.cfg, self.post, NOW + peers.ATTEST_PROBE_S + 1, ai=True, fetch_att=probe)
        self.assertEqual(probe.call_count, 2)

    def test_a_full_network_cycle_keeps_what_the_beat_learned(self):
        """participate() guarda al final el estado que leyó al principio: no puede borrar lo que apuntó el latido (si
        no, sin proveedor se volvería a preguntar a los metadatos en cada ciclo)."""
        self.with_key()
        probe = mock.Mock(return_value=None)
        with mock.patch("arx.modules.cloudid.fetch", probe):
            def no_panels(url):
                raise OSError("offline")
            for t in (NOW, NOW + peers.ATTEST_PROBE_S + 1):          # el segundo, ya con la hora del primero guardada
                peers.participate(self.cfg, post=self.post, fetch=no_panels, now=t, judge=lambda *a, **k: None,
                                  force=True)
        st = peers._load()
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(st.get("attest_provider"), "none")
        self.assertEqual(st.get("attest_probe_at"), int(NOW + peers.ATTEST_PROBE_S + 1))

    def test_status_says_what_this_node_proves(self):
        from arx.modules import peers as P
        self.assertIn("esperando la llave de la autoridad", P.status_text(self.cfg))
        st = P._load()
        st.update(attest_key=self.public.hex(), attest_provider="gcp")
        P._save(st)
        self.assertIn("Google Cloud", P.status_text(self.cfg))
        st.update(attest_provider="none")
        P._save(st)
        self.assertIn("su proveedor no firma", P.status_text(self.cfg))
        self.cfg["network"]["attest"] = "off"
        self.assertIn("apagada", P.status_text(self.cfg))

    def test_the_key_comes_only_from_the_signed_index(self):
        st = {}
        peers._note_attest_key(st, {"attest_x25519": self.public.hex()})
        self.assertEqual(st["attest_key"], self.public.hex())
        peers._note_attest_key(st, {"attest_x25519": "zz"})               # basura: se queda la buena
        self.assertEqual(st["attest_key"], self.public.hex())


class PoolEntry(unittest.TestCase):
    def test_v_only_when_verified_and_pools_without_it_keep_their_root(self):
        base = {"node": "a" * 64, "x25519": "b" * 64, "asn": 1, "country": "DE", "prefix_h": "c" * 64}
        self.assertNotIn("v", jury.pool_entry(base))
        self.assertNotIn("v", jury.pool_entry({**base, "v": None}))
        self.assertNotIn("v", jury.pool_entry({**base, "v": "azure"}))
        self.assertEqual(jury.pool_entry({**base, "v": "gcp"})["v"], "gcp")
        self.assertEqual(jury.pool_root([base]), jury.pool_root([{**base, "v": None}]))

    def test_verification_gives_no_extra_weight_in_the_draw(self):
        """Mismas llaves, unas verificadas y otras no: el orden del sorteo es el mismo (depende solo de la llave)."""
        pool = [{"node": f"{i:064x}", "x25519": "b" * 64, "asn": i, "country": f"C{i % 10}", "prefix_h": f"{i:064x}"}
                for i in range(1, 40)]
        marked = [{**p, "v": "aws"} if i % 2 else p for i, p in enumerate(pool)]
        s = jury.seed(1, "00" * 32, "11" * 32, "22" * 32)
        self.assertEqual([p["node"] for p in jury.order(pool, s)], [p["node"] for p in jury.order(marked, s)])

# ── la autoridad (con el mundo de mentira de las pruebas de rc11: relevo, drand y reloj; firmas de verdad) ──────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "network"))
import test_0123_authority as A  # noqa: E402


def sealed_attest(world, node, at, att, key=None):
    """Lo que manda un nodo: la prueba cifrada para la autoridad y atada a su latido."""
    pub = key or bytes.fromhex(world.authority.attest_pub)
    blob = sealbox.seal_to(pub, json.dumps(att).encode(), attest.attest_aad(world.net, node.pub, at))
    return base64.b64encode(blob).decode()


class Authority(unittest.TestCase):
    def setUp(self):
        self.w = A.mature(self, 20)
        self.judged = []

        def judge(att, net, node, beat_at, asn, country, jwks=None, aws_certs=None):
            self.judged.append((att, node, beat_at, asn, country))
            verdict = att.get("verdict", "verified")
            return {"state": verdict, "provider": att["p"], "country": country, "inst_h": att.get("inst", node),
                    "why": ""}
        self.w.authority.attest_judge = judge

    def beat_with(self, node, att=None, key=None):
        at = int(self.w.t)
        over = {"attest": sealed_attest(self.w, node, at, att, key)} if att else {}
        self.w.relay.beat(node, node.beat(at, self.w.net, **over))

    def next_hour(self):
        self.w.t += A.HOUR
        self.w.beat_all([n for n in self.w.nodes if n not in self.special])
        for n, att, key in self.attests:
            self.beat_with(n, att, key)
        self.w.cycle()

    def run_hours(self, attests, hours=2):
        self.attests = attests
        self.special = [n for n, _a, _k in attests]
        for _ in range(hours):
            self.next_hour()

    def row(self, node):
        return self.w.authority.store.one("SELECT * FROM nodes WHERE node = ?", node.pub)

    def entries(self):
        return {e["node"]: e for e in self.w.pool()["entries"]}

    def test_a_verified_node_is_marked_in_the_pool_and_only_derived_facts_are_kept(self):
        n = self.w.nodes[3]
        att = {"p": "gcp", "t": "SECRET-TOKEN-acme-prod"}
        self.run_hours([(n, att, None)])
        self.assertTrue(self.judged)
        got, node, beat_at, asn, country = self.judged[-1]
        self.assertEqual((got, node, asn, country), (att, n.pub, n.asn, n.country))
        r = self.row(n)
        self.assertEqual((r["att_state"], r["att_provider"]), ("verified", "gcp"))
        dump = json.dumps([dict(x) for x in self.w.authority.store.all("SELECT * FROM nodes")])
        self.assertNotIn("SECRET-TOKEN", dump)                              # el token no se guarda
        e = self.entries()
        self.assertEqual(e[n.pub].get("v"), "gcp")
        self.assertNotIn("v", e[self.w.nodes[4].pub])

    def test_a_liar_is_not_eligible(self):
        n = self.w.nodes[5]
        self.run_hours([(n, {"p": "aws", "verdict": "invalid"}, None)])
        self.assertEqual(self.row(n)["att_state"], "invalid")
        self.assertNotIn(n.pub, self.entries())
        self.assertFalse(self.w.authority._reporter_ok(n.pub, int(self.w.t)))

    def test_one_instance_two_nodes_none_verified(self):
        a, b = self.w.nodes[6], self.w.nodes[7]
        self.run_hours([(a, {"p": "gcp", "inst": "same"}, None), (b, {"p": "gcp", "inst": "same"}, None)])
        e = self.entries()
        self.assertNotIn("v", e[a.pub])
        self.assertNotIn("v", e[b.pub])
        self.assertIn(a.pub, e)                                              # siguen siendo elegibles

    def test_sealed_for_another_key_is_not_a_lie(self):
        """Tras rotar la llave de la autoridad, un nodo puede mandar una prueba para la vieja: no se abre, no miente."""
        n = self.w.nodes[8]
        _s, other = sealbox.x25519_keypair()
        self.run_hours([(n, {"p": "gcp"}, other)])
        self.assertEqual(self.row(n)["att_state"], "unverified")
        self.assertIn(n.pub, self.entries())

    def test_status_counts_by_state_and_provider(self):
        self.run_hours([(self.w.nodes[3], {"p": "gcp"}, None), (self.w.nodes[5], {"p": "aws", "verdict": "invalid"},
                                                                 None)])
        got = self.w.authority.status()["attest"]
        self.assertEqual((got.get("verified:gcp"), got.get("invalid:aws")), (1, 1))

    def test_every_host_sees_how_many_confirmations_came_from_verified_nodes(self):
        w = self.w
        verified = {n.pub for n in w.nodes[1::2]}

        def beat_all(nodes=None):
            for n in (w.nodes if nodes is None else nodes):
                self.beat_with(n, {"p": "aws", "inst": n.pub} if n.pub in verified else None)
        w.beat_all = beat_all
        w.ready_for_a_report()
        cid = w.report(w.nodes[0])
        w.draw(cid)
        panel = w.panel(cid)
        marked = {p["node"] for p in panel["panel"] if p.get("v") == "aws"}
        self.assertEqual(marked, {p["node"] for p in panel["panel"]} & verified)
        self.assertTrue(marked)
        w.vote_all(cid)
        w.cycle()
        w.authority.approve(cid)
        w.cycle()
        feed = w.published("network.json", "feed")
        (item,) = feed["items"]
        self.assertEqual(item["draw"]["verified"], sorted(marked))
        bodies = {}
        ip, why = jury.verify_item(item, "prod", A.epoch(feed["issued"]), consensus.unseal, bodies=bodies)
        self.assertEqual(why, "")
        self.assertEqual(set(bodies), set(item["panel"]))                   # todos votaron (vote_all)
        from arx.modules import vaccines
        vid, v = vaccines._network_vaccine(item, ip, A.datetime.fromtimestamp(w.t, A.timezone.utc), "k" * 64,
                                           A.datetime.fromtimestamp(w.t, A.timezone.utc),
                                           vconf=jury.verified_confirms(item, bodies))
        self.assertIn(f"{len(marked)} de nodos verificados", v["description"])

    def test_the_signed_index_carries_the_authority_attest_key(self):
        self.run_hours([])
        index = self.w.published("network-panels.json", "panels")
        self.assertEqual(index.get("attest_x25519"), self.w.authority.attest_pub)
        secret_file = os.path.join(self.w.state, "attest.key")
        self.assertEqual(os.stat(secret_file).st_mode & 0o077, 0)          # solo su dueño


if __name__ == "__main__":
    unittest.main()
