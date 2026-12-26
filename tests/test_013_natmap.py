"""Arx 0.1.3 · natmap: detrás de un NAT, qué puerto público acaba en cuál de este servidor, con lo que ve su testigo desde fuera.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import attack, baseline, doctor, localnet, logchain, natmap, nftnl, outscan, witness, witness_cli  # noqa: E402
from arx.modules import witness_server as ws  # noqa: E402
import test_0107_outscan as fromoutside  # noqa: E402

ROUTER, INSIDE, WITNESS = "45.10.20.30", "192.168.1.10", "192.0.2.80"


def came(*its) -> list[dict]:
    """Lo que apuntó la regla: (puerto del que sale la llamada, puerto de aquí)."""
    return [{"key": s.to_bytes(2, "big") + b"\0\0" + d.to_bytes(2, "big") + b"\0\0"} for s, d in its]


class Text(unittest.TestCase):
    def test_what_the_witness_says(self):
        self.assertEqual(natmap.clean({"nat": True, "on": True, "look": 900, "ago": 60, "ports": [[2222, 40001], [443, 0]]}, 1000.0),
                         {"on": True, "look": 900, "start": 940.0, "ports": [[2222, 40001], [443, 0]]})
        self.assertEqual(natmap.clean({"nat": True}, 1000.0), {"on": False})
        for raw in (None, [], "x", {}, {"nat": 1, "on": True}):
            self.assertIsNone(natmap.clean(raw, 1000.0))
        for bad in ({"look": "x"}, {"ago": -1}, {"ago": True}, {"ports": {}}, {"look": float("nan")}):
            self.assertEqual(natmap.clean({"nat": True, "on": True, "look": 900, "ago": 60, "ports": [], **bad}, 1000.0), {"on": True}, bad)
        its = natmap.clean({"nat": True, "on": True, "look": 900, "ago": 60, "ports": [[0, 1], [70000, 1], ["a", 1], [22], 5, [22, True]] + [[22, 1]] * 9999}, 0.0)
        self.assertLess(len(its["ports"]), natmap.PORTS_MAX)
        self.assertEqual({tuple(p) for p in its["ports"]}, {(22, 1)})

    def test_the_rule(self):
        text = natmap.rules_text({ipaddress.ip_address("192.0.2.80"), ipaddress.ip_address("2001:db8::5")})
        self.assertIn("add rule inet arx natmap ip saddr { 192.0.2.80 } tcp flags & (syn | ack) == syn update @natseen { tcp sport . tcp dport }\n", text)
        self.assertIn("add rule inet arx natmap ip6 saddr { 2001:db8::5 } ", text)
        self.assertNotIn("add rule", natmap.rules_text(()))
        self.assertTrue(natmap.rules_text(()).endswith("delete chain inet arx natmap\ndelete set inet arx natseen\n"))

    def test_the_two_halves(self):
        for ports, arrived, want in (
                ([[2222, 40001], [443, 40002]], {40001: {22}, 40002: {443}}, [[443, 443], [2222, 22]]),
                ([[2222, 40001], [80, 40002]], {40001: {22}}, [[2222, 22]]),                  # el 80 es del router, o de otro equipo
                ([[2222, 40001]], {40001: {22, 8080}}, []),                                    # podría ser cualquiera de los dos
                ([[2222, 40001]], {61000: {22, 9}}, [[0, 22]]),                                # el NAT cambia también de dónde sale
                ([[7547, 40000]], {40000: {9999}}, []),                                        # abierto en el router, y aquí llamaron a uno cerrado
                ([[7547, 40000], [443, 40000]], {40000: {443}}, [[443, 443]]),               # la misma salida dos veces: el otro, sin explicar
                ([], {61000: {22}}, []), ([[2222, 40001]], {}, [])):
            self.assertEqual(natmap.pairs(ports, arrived, {22, 443}), want, (ports, arrived))


class Behind(fromoutside.FromOutside):
    """El servidor está detrás de un router: el latido llega desde la dirección de este. `forward`: lo que el router reenvía."""

    def setUp(self):
        super().setUp()
        self.decl = {"tcp": [22, 445], "addrs": [INSIDE]}
        self.open, self.forward = {80, 2222}, {2222: 22}
        self.sets, self.loads, self.added = None, [], []
        natmap.reset()
        self.addCleanup(natmap.reset)
        for obj, name, fn in ((nftnl, "set_elements", lambda name: self.sets), (natmap, "_listener", lambda port: "sshd"),
                              (natmap, "clean", lambda raw, now, real=natmap.clean: real(raw, self.clock.t)),        # los dos, con el mismo reloj
                              (nftnl, "has_set", lambda name: self.sets is not None),
                              (baseline, "update_items", lambda key, add: self.added.append((key, add)))):
            p = mock.patch.object(obj, name, fn)
            p.start()
            self.addCleanup(p.stop)

    def route(self, url, pin, path, obj, timeout=10):
        obj = json.loads(json.dumps(obj))
        status, out = (self.w.pair(obj, ROUTER) if path == "/v1/pair" else self.w.beat(obj, ROUTER))
        return {**json.loads(json.dumps(out)), "_status": status, "ok": out.get("ok", status == 200), "_peer": WITNESS}

    def nft(self, text):
        self.loads.append(text)
        self.sets = [] if "add rule" in text else None
        return True

    def scan(self, addr, ports, sources=None):
        self.scans.append((addr, len(list(ports))))
        self.assertIsNotNone(sources)
        for p in self.open:
            sources[p] = 40000 + p
            if p in self.forward and self.sets is not None:
                self.sets += came((40000 + p, self.forward[p]))
        return set(self.open)

    def minute(self, known=()):
        self.beat()
        natmap.scan(self.nft, now=self.clock.t)
        return natmap.findings(known)

    def look(self, known=()):
        """Una mirada entera desde fuera, y el latido que la cuenta."""
        self.clock.t += 2 * ws.SCAN_EVERY_S
        self.minute()
        self.assertEqual(self.w.scan_round(self.scan), 0)
        return self.minute(known)

    def allowed(self):
        aid = self.pair()
        self.beat()
        self.assertIsNotNone(ws.set_nat_ok(aid, base=self.w.base))
        self.minute()
        return aid

    def target(self):
        return witness.status_targets()[0]

    def test_nobody_said_the_address_is_theirs(self):
        self.pair()
        self.beat()
        self.assertEqual((self.look(), self.scans, [t for t in self.loads if "add rule" in t]), ([], [], []))
        self.assertIn("arx witness nat-ok", natmap.told(self.target()))

    def test_the_first_look_and_a_new_one(self):
        self.allowed()
        self.assertEqual(len(self.loads), 1)
        self.assertEqual(natmap.told(self.target()), "detrás de un NAT: el testigo aún no ha terminado de mirar desde fuera")
        self.assertEqual(self.look(), [])
        self.assertEqual(self.added, [(localnet.SET, ["nat 2222 to 22"])])
        self.assertIn("2222 → 22", natmap.told(self.target()))
        self.assertNotIn("80", natmap.told(self.target()).split("·")[1])                    # el del router no es de aquí
        self.assertEqual(self.hidden(), [])                                                   # ni el testigo lo da por escondido
        known = ["nat 2222 to 22"]
        self.assertEqual(self.look(known), [])
        self.open.add(8443)
        self.forward[8443] = 445
        (f,) = self.look(known)
        self.assertEqual((f["sev"], f["kind"], f["set"], f["item"], f["target"]),
                         ("med", "nat_port", localnet.SET, "nat 8443 to 445", {"port": 445, "public_port": 8443, "program": "sshd"}))
        self.assertIn("el puerto 8443 de la dirección pública", f["detail"])
        self.assertEqual(self.minute([*known, f["item"]]), [])
        self.assertEqual((len(self.loads), attack.technique_ids("nat_port")), (1, ["T1133"]))

    def test_none_leads_here(self):
        self.allowed()
        self.forward = {}
        self.assertEqual(self.look(), [])
        self.assertIn("detrás de un NAT sin puertos hacia aquí", natmap.told(self.target()))

    def test_a_look_older_than_the_rule_says_nothing(self):
        aid = self.pair()
        self.beat()
        ws.set_nat_ok(aid, base=self.w.base)
        self.clock.t += 2 * ws.SCAN_EVERY_S
        self.beat()
        self.w.scan_round(self.scan)                                                          # el testigo mira antes de que esté la regla
        self.minute()
        self.assertNotIn("natmap", self.target())
        self.look()
        self.assertEqual(self.target()["natmap"]["pairs"], [[2222, 22]])

    def test_it_stops(self):
        aid = self.allowed()
        self.look()
        ws.set_nat_ok(aid, True, base=self.w.base)
        self.minute()
        self.assertEqual((len(self.loads), "delete chain inet arx natmap" in self.loads[-1], natmap._state["have"]), (2, True, frozenset()))
        self.minute()
        self.assertEqual(len(self.loads), 2)

    def test_the_beat_of_a_command_does_not_touch_it(self):
        """El testigo solo le cuenta lo que ve al servicio: al latido de una orden no se lo dice, y eso no es que ya no mire."""
        self.allowed()
        before = self.target()["nat"]
        self.clock.t += 120
        with mock.patch.object(witness, "_SOURCE", ["cli"]):
            witness.beat_once()
        self.assertEqual(self.target()["nat"], before)
        self.assertTrue(before["on"])

    def test_the_counts_are_read_once_per_look(self):
        self.allowed()
        self.look()
        with mock.patch.object(natmap, "_arrived", side_effect=AssertionError):
            self.clock.t += 60
            self.minute()
        self.sets = None                                                                      # alguien rehízo la tabla: se vuelve a poner
        n = len(self.loads)
        self.minute()
        self.assertEqual((len(self.loads), self.sets), (n + 1, []))

    def test_a_look_that_ends_while_it_learns(self):
        self.allowed()
        self.look()
        url = self.target()["url"] if "url" in self.target() else next(iter(witness._load()["targets"]))
        self.assertIs(witness._update_target(url, natmap=lambda was: {**was, "n": 1})["natmap"]["learned"], True)
        self.assertEqual(self.target()["natmap"]["n"], 1)

    def test_the_doctor_offers_it(self):
        aid = self.pair()
        self.beat()

        def said():
            with mock.patch.object(logchain, "head", lambda: None):
                return doctor.check_witness({"now": types.SimpleNamespace(timestamp=lambda: self.target()["last_ok"] + 1)})["detail"]
        self.assertIn("arx witness nat-ok", said())
        ws.set_nat_ok(aid, base=self.w.base)
        self.beat()
        self.assertTrue(self.target()["nat"]["on"])
        self.assertNotIn("nat-ok", said())

    def test_no_address_is_kept(self):
        self.allowed()
        self.look()
        self.assertEqual(set(self.target()["natmap"]), {"look", "at", "pairs", "learned"})

    def test_the_command(self):
        aid = self.pair()
        self.beat()
        args = types.SimpleNamespace(witness_cmd="nat-ok", server=aid, remove=False)
        with mock.patch.object(ws, "drop_privileges", lambda: None), mock.patch.object(ws, "base_dir", lambda: self.w.base), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual((witness_cli.run(args), ws.nat_ok(self.w.base)), (0, {aid}))
            args.remove = True
            self.assertEqual((witness_cli.run(args), ws.nat_ok(self.w.base)), (0, set()))
            args.server = "nobody"
            self.assertEqual(witness_cli.run(args), 1)
        self.assertIn("✓", out.getvalue())


for _n in [n for n in dir(fromoutside.FromOutside) if n.startswith("test_")]:                     # los suyos corren en su fichero
    setattr(Behind, _n, None)


class Routed(unittest.TestCase):
    def test_a_public_address_the_server_does_not_have(self):
        decl = {"tcp": [22], "addrs": [INSIDE]}
        self.assertTrue(outscan.routed(ROUTER, decl))
        self.assertTrue(outscan.routed(f"::ffff:{ROUTER}", decl))
        for addr, d in ((ROUTER, {**decl, "addrs": [ROUTER]}), ("10.0.0.1", decl), ("127.0.0.1", decl), ("x", decl), (None, decl), (ROUTER, None)):
            self.assertFalse(outscan.routed(addr, d), (addr, d))

    def test_where_each_call_leaves_from(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            s.settimeout(5)
            port, sources = s.getsockname()[1], {}
            self.assertEqual(outscan.scan("127.0.0.1", [port], timeout=2, sources=sources), {port})
            self.assertEqual(s.accept()[1][1], sources[port])


if __name__ == "__main__":
    unittest.main()
