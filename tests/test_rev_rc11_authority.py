"""Revisión cruzada (pista Q, rc11) de la autoridad de la red (tools/network/authority.py, d19a4dd y 76dfbe2) y de lo
que comparte con jury.py y los hosts. Defectos con su prueba en rojo; el arreglo es del centro.

HZ#7  Una recusación repite el sorteo entero sin el recusado (authority._recuse → jury.draw(recused=…)). Al salir,
      libera sus topes de ASN, país y prefijo: pueden entrar DOS candidatos que antes quedaban fuera, y el panel se
      llena antes de llegar a un jurado honrado que ya estaba (y quizá ya votó: su voto deja de contar). El docstring de
      jury.draw dice «nadie más se sustituye». drand y la foto son públicos: un jurado puede calcularlo y recusarse
      solo cuando le conviene. Con topes que muerden (pocas redes), 10 de 420 recusaciones expulsan a otro.
HZ#8  (bajo) Una delegación de red SIN `net` vale en cualquier red: los hosts (vaccines.update_network,
      peers.open_panels) y la autoridad usan d.get("net", <la suya>). feed.py ya siempre lo pone, y network-delegation
      es nueva en rc11: exigirlo no rompe nada y cierra la puerta a una delegación de laboratorio firmada con la maestra
      real que no lo diga.

Corre con:  python -m unittest tests.test_rev_rc11_authority
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools", "network"))

from arx import consensus, ed25519, jury  # noqa: E402
from arx.modules import vaccines  # noqa: E402

import authority  # noqa: E402

NOW = 1_765_400_000


def _key(i: int) -> tuple[bytes, str]:
    s = (i + 7000).to_bytes(4, "big") * 8
    return s, ed25519.public_key(s).hex()


class RecusalReplacesOnlyTheRecused(unittest.TestCase):
    """HZ#7: tras una recusación, los demás jurados siguen; solo entra uno nuevo en lugar del recusado."""

    def setUp(self):
        # pocas redes y pocos países: los topes de diversidad muerden (como en una red joven)
        self.pool = [{"node": hashlib.sha256(f"juror-{i}".encode()).hexdigest(), "x25519": "00" * 32,
                      "asn": 64500 + i % 6, "country": ["DE", "FR", "NL", "PL"][i % 4], "prefix_h": f"p{i}"}
                     for i in range(30)]
        self.rep = {"node": "ee" * 32, "asn": 1, "country": "ZZ", "prefix_h": "zz"}
        self.cid = "ab" * 32

    def _cases(self):
        for t in range(60):
            rnd = hashlib.sha256(f"rnd-{t}".encode()).hexdigest()
            panel = jury.draw(self.cid, 9, rnd, self.pool, self.rep, n=7)
            if panel:
                yield rnd, [p["node"] for p in panel]

    def test_control_the_recused_leaves_and_the_size_holds(self):
        for rnd, keys in self._cases():
            again = jury.draw(self.cid, 9, rnd, self.pool, self.rep, n=7, recused={keys[0]})
            if again:
                self.assertNotIn(keys[0], [p["node"] for p in again])
                self.assertEqual(len(again), 7)

    def test_nobody_else_is_replaced(self):
        ejected = []
        for rnd, keys in self._cases():
            for x in keys:
                again = jury.draw(self.cid, 9, rnd, self.pool, self.rep, n=7, recused={x})
                if again is None:
                    continue
                lost = (set(keys) - {x}) - {p["node"] for p in again}
                if lost:
                    ejected.append((rnd[:8], x[:8], sorted(k[:8] for k in lost)))
        self.assertEqual(ejected, [], f"{len(ejected)} recusaciones expulsan a un jurado que no se recusó")


class DelegationMustSayItsNet(unittest.TestCase):
    """HZ#8: una delegación de red sin `net` no vale ni en prod ni en lab (ni para los hosts ni para la autoridad)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": os.path.join(self.tmp, "cfg"),
                                         "ARX_STATE_DIR": os.path.join(self.tmp, "state")})
        p.start()
        self.addCleanup(p.stop)
        self.master_sec, self.master_pk = _key(1)
        self.net_sec, self.net_pk = _key(2)
        self.now = datetime.fromtimestamp(NOW, timezone.utc)

    def _delegation(self, **extra):
        return consensus.seal({"kind": "network-delegation", "network_key": self.net_pk, "serial": 1,
                               "not_before": (self.now - timedelta(days=1)).isoformat(),
                               "not_after": (self.now + timedelta(days=20)).isoformat(), **extra}, self.master_sec)

    def _host(self, delegation, net="prod"):
        feed = consensus.seal({"kind": "network-feed", "net": net, "serial": 1, "issued": self.now.isoformat(),
                               "items": []}, self.net_sec)
        raw = json.dumps({"delegation": delegation, "feed": feed}).encode()
        cfg = {"network": {"net": net, "lab_master": self.master_pk}} if net == "lab" else {}
        with mock.patch.object(vaccines, "_legit_sources", lambda: (set(), [])):
            return vaccines.update_network(fetch=lambda url: raw, pubkey=self.master_pk, cfg=cfg, now=self.now)

    def test_control_a_delegation_for_this_net_is_accepted(self):
        self.assertTrue(self._host(self._delegation(net="prod"))["ok"])
        self.assertFalse(self._host(self._delegation(net="lab"))["ok"])

    def test_a_host_refuses_a_delegation_that_does_not_say_its_net(self):
        for net in ("prod", "lab"):
            with self.subTest(net=net):
                self.assertFalse(self._host(self._delegation(), net)["ok"])

    def _authority(self, delegation):
        path = os.path.join(self.tmp, "delegation.json")
        with open(path, "w") as f:
            json.dump(delegation, f)
        a = authority.Authority(os.path.join(self.tmp, "auth"), "prod", secret=self.net_sec, delegation=path,
                                master=self.master_pk, clock=lambda: NOW, log=lambda m: None)
        self.addCleanup(a.close)
        return a

    def test_control_the_authority_publishes_with_its_net(self):
        self.assertIsNotNone(self._authority(self._delegation(net="prod")).delegation())

    def test_the_authority_refuses_a_delegation_that_does_not_say_its_net(self):
        self.assertIsNone(self._authority(self._delegation()).delegation())


if __name__ == "__main__":
    unittest.main()
