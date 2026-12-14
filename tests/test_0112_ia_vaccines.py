"""0.1.2 · pista «ia»: la red de vacunas (anexo 02, y 04-M10 y 07-#10 de DevelopDocs/analisis-integral).

  02-H6  canal de señuelos sin tope y revocación que tardaba 24 h (ahora viaja en cada paquete delegado)
  02-H7  redes de hasta /16 (/32 en IPv6) y «nunca contra legítimos» solo en dos canales
  02-H10 ReDoS polinómico en las reglas y reglas sin presupuesto fuera del hilo principal
  04-M10 actualización sin guarda de reentrada, y sin marcar lo que falla
  07-#10 un `expires` sin zona dejaba TODAS las vacunas inertes en silencio

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import importlib.util  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config, consensus  # noqa: E402
from arx.modules import baseline, recon, response, sensors, vaccines  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "arx_feed_0112", os.path.join(os.path.dirname(__file__), "..", "tools", "vaccines", "feed.py"))
feed = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(feed)

NOW = datetime(2026, 12, 13, 18, 0, tzinfo=timezone.utc)
MASTER = bytes(range(32))
MASTER_PUB = feed.ed25519.public_key(MASTER).hex()
NAS = b"n" * 32
NAS_PUB = feed.ed25519.public_key(NAS).hex()


def ips(n, start=0):
    return [f"185.{220 + (i + start) // 65536 % 30}.{(i + start) // 256 % 256}.{(i + start) % 256}" for i in range(n)]


def decoy_v(vid, addrs, now=NOW, hours=48):
    return {"id": vid, "version": int(now.timestamp()), "description": "señuelo", "attack": [],
            "iocs": {"ips": addrs, "sha256": []}, "expires": (now + timedelta(hours=hours)).isoformat(timespec="seconds"),
            "rollout": 100}


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        self.legit = (set(), [])
        for obj, name, value in ((vaccines, "_host_samples", lambda: []), (vaccines, "_host_bucket", lambda vid: 0),
                                 (vaccines, "_now", lambda: NOW)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        vaccines._reset_index()
        self.addCleanup(vaccines._reset_index)

    def outer(self, vs, serial=1, revocations=None, deleg=None):
        deleg = deleg or feed.delegate(MASTER, NAS_PUB, 30, 1, now=NOW)
        body = {"kind": "decoy-feed", "serial": serial, "issued": NOW.isoformat(timespec="seconds"), "vaccines": vs}
        out = {"delegation": deleg, "feed": consensus.seal(body, NAS)}
        if revocations is not None:
            out["revocations"] = revocations
        return out

    def receive(self, outer, now=NOW):
        raw = json.dumps(outer).encode()
        with mock.patch.object(vaccines, "_legit_sources", lambda: self.legit):
            return vaccines.update_decoy(fetch=lambda url: raw, pubkey=MASTER_PUB, cfg={}, now=now)


# ── 02-H6 ────────────────────────────────────────────────────────────────────
class DecoyCaps(_Base):
    def test_at_most_five_vaccines_per_package(self):
        vs = [decoy_v(f"decoy.d{i}.20261213", ips(10, 10 * i)) for i in range(8)]
        with mock.patch.object(response, "record", lambda e: None):
            out = self.receive(self.outer(vs))
        self.assertEqual(len(out["applied"]), vaccines.DECOY_MAX_PER_PACKAGE)

    def test_the_channel_never_holds_more_than_its_live_cap_on_this_host(self):
        """Antes: 20 vacunas × 50 IP cada 15 min, acumuladas sin tope hasta que llegara la retirada."""
        rec = []
        with mock.patch.object(response, "record", lambda e: rec.append(e)):
            for serial in range(1, 16):   # 15 paquetes de 5 vacunas × 50 IP = 3750 IP ofrecidas
                vs = [decoy_v(f"decoy.s{serial}v{i}.20261213", ips(50, 1000 * serial + 50 * i)) for i in range(5)]
                self.receive(self.outer(vs, serial=serial))
        applied = vaccines._load()["applied"]
        live = sum(len(a["iocs"]["ips"]) for a in applied.values() if a.get("channel") == "decoy")
        self.assertEqual(live, vaccines.DECOY_MAX_LIVE_IPS)
        self.assertTrue(any("ya tiene" in str(e.get("detail")) for e in rec))

    def test_expired_decoy_vaccines_free_their_room(self):
        st = {"applied": {"decoy.old.1": {"channel": "decoy", "iocs": {"ips": ips(500)}, "key": NAS_PUB,
                                          "expires": (NOW - timedelta(hours=1)).isoformat()}}}
        self.assertEqual(vaccines._live_decoy_ips(st["applied"], NOW), 0)


class Revocations(_Base):
    def revocation(self, serial=1, decoy=(), network=(), ids=(), key=MASTER):
        body = {"kind": "revocations", "serial": serial, "issued": NOW.isoformat(timespec="seconds"),
                "decoy_revoked": list(decoy), "network_revoked": list(network), "revoked": list(ids)}
        return consensus.seal(body, key)

    def test_a_revocation_travels_inside_the_decoy_package_and_drops_the_key_at_once(self):
        """Antes la retirada solo llegaba con el paquete revisado (cada 24 h); con la llave del NAS comprometida, un
        día entero de IP nuevas cada 15 min."""
        with mock.patch.object(response, "record", lambda e: None):
            out = self.receive(self.outer([decoy_v("decoy.a.20261213", ips(10))]))
            self.assertEqual(out["applied"], ["decoy.a.20261213"])
            out = self.receive(self.outer([decoy_v("decoy.b.20261213", ips(10, 50))], serial=2,
                                          revocations=self.revocation(decoy=[NAS_PUB])))
        self.assertFalse(out["ok"])
        st = vaccines._load()
        self.assertNotIn("decoy.a.20261213", st["applied"])
        self.assertIn(NAS_PUB, st["decoy_revoked"])
        self.assertEqual(st["revocations_serial"], 1)

    def test_only_the_master_signs_revocations_and_an_old_one_does_nothing(self):
        st = {"applied": {"decoy.a": {"channel": "decoy", "key": NAS_PUB, "iocs": {"ips": ["185.220.0.1"]}}}}
        with mock.patch.object(response, "record", lambda e: None):
            self.assertEqual(vaccines.apply_revocations(self.revocation(decoy=[NAS_PUB], key=NAS), MASTER_PUB, st,
                                                        NOW), [])   # la llave delegada no se retira a sí misma (ni a otra)
            self.assertIn("decoy.a", st["applied"])
            self.assertEqual(vaccines.apply_revocations(self.revocation(serial=3, ids=["x.1"]), MASTER_PUB, st, NOW),
                             [])
            self.assertEqual(vaccines.apply_revocations(self.revocation(serial=2, decoy=[NAS_PUB]), MASTER_PUB, st,
                                                        NOW), [], "serial más viejo: repetida")
        self.assertIn("decoy.a", st["applied"])

    def test_a_revocation_from_the_future_is_refused(self):
        body = {"kind": "revocations", "serial": 1, "issued": (NOW + timedelta(hours=2)).isoformat(),
                "decoy_revoked": [NAS_PUB]}
        st = {"applied": {}}
        self.assertEqual(vaccines.apply_revocations(consensus.seal(body, MASTER), MASTER_PUB, st, NOW), [])
        self.assertNotIn("revocations_serial", st)

    def test_the_producer_tool_keeps_the_whole_list_and_raises_the_serial(self):
        first = feed.revocations(MASTER, decoy_revoked=[NAS_PUB], now=NOW)
        second = feed.revocations(MASTER, first, network_revoked=["ab" * 32], revoked=["decoy.x.1"], now=NOW)
        body = consensus.unseal(second, MASTER_PUB)
        self.assertEqual((body["kind"], body["serial"]), ("revocations", 2))
        self.assertEqual(body["decoy_revoked"], [NAS_PUB], "acumulativa: lo de la anterior sigue")
        self.assertEqual(body["network_revoked"], ["ab" * 32])
        with self.assertRaises(ValueError):
            feed.revocations(MASTER, decoy_revoked=["no-hex"])
        with self.assertRaises(ValueError):
            feed.revocations(MASTER, consensus.seal({"kind": "revocations", "serial": 1}, NAS))   # otra llave

    def test_the_nas_carries_the_revocations_in_its_decoy_package(self):
        rev = feed.revocations(MASTER, decoy_revoked=["cd" * 32], now=NOW)
        out = feed.decoy_feed([{"arx_indicators": 1, "ips": ["185.220.101.4"], "sha256": []}], "d1", NAS,
                              feed.delegate(MASTER, NAS_PUB, 30, 1, now=NOW), 1, now=NOW, revoked=rev)
        self.assertEqual(out["revocations"], rev)
        with mock.patch.object(response, "record", lambda e: None):
            got = self.receive(out)
        self.assertTrue(got["ok"])
        self.assertIn("cd" * 32, vaccines._load()["decoy_revoked"])


# ── 02-H7 ────────────────────────────────────────────────────────────────────
class Prefixes(_Base):
    def vaccine(self, net):
        return {"id": "v.net", "version": 1, "description": "red", "iocs": {"ips": [net]}}

    def test_never_broader_than_a_slash_24_or_a_slash_48(self):
        for net in ("185.220.0.0/16", "185.220.100.0/23", "2a00:1450::/32", "2a00:1450:4000::/47"):
            self.assertEqual(vaccines.validate(self.vaccine(net), [])[0], "hostile", net)
        for net in ("185.220.101.0/24", "185.220.101.4", "2a00:1450:4001::/48", "2a00:1450:4001:81c::1"):
            self.assertEqual(vaccines.validate(self.vaccine(net), [])[0], "valid", net)


class NeverAgainstLegit(_Base):
    """«Nunca contra lo legítimo» se aplicaba al recibir señuelos y red, no al buscar: una red del canal revisado (o
    una IP que pasó a legítima después) cerraba al administrador."""

    def test_findings_skip_what_this_host_trusts_in_every_channel(self):
        admin, attacker = "198.51.100.7", "185.220.101.9"
        st = {"applied": {
            "reviewed.1": {"version": 1, "iocs": {"ips": ["198.51.100.0/24", attacker]}},
            "decoy.1": {"channel": "decoy", "iocs": {"ips": [admin]}, "expires": (NOW + timedelta(hours=5)).isoformat()},
            "net.1": {"channel": "network", "iocs": {"ips": [admin]}, "expires": (NOW + timedelta(hours=5)).isoformat()}}}
        config.write_json(vaccines._path(), st)
        baseline.save({"meta": {"sealed": True}, "sets": {"login_users": {f"ana@{admin}": 1}}})
        conns = [{"remote_ip": admin, "state": "ESTABLISHED"}, {"remote_ip": attacker, "state": "ESTABLISHED"}]
        with mock.patch.object(recon, "collect_connections", lambda: conns), \
                mock.patch.object(sensors, "_scan_from_nft", lambda: {}), \
                mock.patch.object(recon, "local_ips", lambda: {"127.0.0.1"}), \
                mock.patch.object(recon, "default_gateways", lambda: set()), \
                mock.patch.object(response, "ssh_session_peers", lambda: set()):
            got = [f["target"]["ip"] for f in vaccines.findings()]
        self.assertEqual(got, [attacker])


# ── 02-H10 ───────────────────────────────────────────────────────────────────
class Regex(_Base):
    def test_adjacent_large_quantifiers_are_rejected(self):
        for rx in (".{0,1024}.{0,1024}", "a.{0,600}b.{0,600}c", "x.{0,16}y.{0,16}z.{0,16}w",
                   "(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)(?:a|b)"
                   "(?:a|b)(?:a|b)(?:a|b)(?:a|b)"):
            self.assertIsNotNone(vaccines._unsafe_regex(rx), rx)
        for rx in ("curl.{0,40}\\|\\s{0,3}bash", "wget.{0,64}chmod.{0,64}\\./", "eval\\(base64_decode\\(",
                   "[A-Za-z0-9+/]{40}"):
            self.assertIsNone(vaccines._unsafe_regex(rx), rx)

    def test_the_isolated_matcher_has_a_real_cpu_budget(self):
        """Fuera del hilo principal `_time_budget` no actúa; el subproceso con RLIMIT_CPU sí corta un retroceso."""
        started = time.monotonic()
        self.assertIsNone(vaccines.match_isolated(["(a+)+$"], [b"a" * 40 + b"!"], cpu_s=1))
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(vaccines.match_isolated(["b.d", "zz"], [b"abcde", b"xx", b"bxd"]), [[0, 2], []])

    def test_static_hits_off_the_main_thread_use_the_budget(self):
        config.write_json(vaccines._path(), {"applied": {"v.slow": {"version": 1, "iocs": {}, "rules": [
            {"id": "slow", "verdict": "malicious", "regex": "(a+)+$"}]}, "v.ok": {"version": 1, "iocs": {}, "rules": [
                {"id": "ok", "verdict": "suspicious", "regex": "evil-marker"}]}}})
        out = {}

        def worker():
            with mock.patch.object(vaccines, "RULES_HIT_CPU_S", 1):
                out["slow"] = vaccines.static_hits("a" * 40 + "!", "0" * 64)
                out["fast"] = None
            config.write_json(vaccines._path(), {"applied": {"v.ok": {"version": 1, "iocs": {}, "rules": [
                {"id": "ok", "verdict": "suspicious", "regex": "evil-marker"}]}}})
            vaccines._reset_index()
            out["fast"] = vaccines.static_hits("xx evil-marker yy", "0" * 64)
        t = threading.Thread(target=worker)
        t.start()
        t.join(60)
        self.assertFalse(t.is_alive(), "un hilo no puede quedarse colgado en una regla")
        self.assertEqual([h["rule"] for h in out["slow"]], ["vaccine-budget"])
        self.assertEqual([h["rule"] for h in out["fast"]], ["vaccine-v.ok-ok"])

    def test_validate_checks_rules_in_the_isolated_process(self):
        v = {"id": "r.1", "version": 1, "description": "regla", "iocs": {}, "rules": [
            {"id": "m", "verdict": "malicious", "regex": "arx-test-marker-[0-9]{4}",
             "must_match": ["xx arx-test-marker-1234 yy"], "must_not_match": ["arx-test-marker-12"]}]}
        self.assertEqual(vaccines.validate(v, [])[0], "valid")
        v["rules"][0]["must_not_match"] = ["arx-test-marker-9999"]
        self.assertEqual(vaccines.validate(v, [])[0], "insufficient")
        host = [("/usr/bin/tool", b"\x7fELF arx-test-marker-0001", "ab" * 32)]
        v["rules"][0]["must_not_match"] = ["nada"]
        status, why = vaccines.validate(v, host)
        self.assertEqual(status, "insufficient")
        self.assertIn("/usr/bin/tool", why)
        with mock.patch.object(vaccines, "match_isolated", lambda *a, **k: None):
            self.assertEqual(vaccines.validate(v, [])[0], "insufficient", "sin veredicto, nunca «vale»")


# ── 04-M10 ───────────────────────────────────────────────────────────────────
class Reentrance(_Base):
    def test_never_two_updates_at_once(self):
        calls = []
        gate = threading.Event()

        def slow(*a, **k):
            calls.append(1)
            gate.wait(5)
        with mock.patch.object(vaccines, "update", slow), mock.patch.object(vaccines, "due", lambda: True), \
                mock.patch.object(vaccines, "network_due", lambda: False), \
                mock.patch.object(vaccines, "decoy_due", lambda: False):
            t = threading.Thread(target=vaccines.update_safely)
            t.start()
            for _ in range(100):
                if calls:
                    break
                time.sleep(0.01)
            vaccines.update_safely()   # el barrido siguiente, con la red aún lenta
            gate.set()
            t.join(5)
        self.assertEqual(len(calls), 1)
        self.assertFalse(vaccines.running())

    def test_a_failure_is_marked_as_checked(self):
        def boom(*a, **k):
            raise RuntimeError("x")
        with mock.patch.object(vaccines, "update_decoy", boom), mock.patch.object(vaccines, "due", lambda: False), \
                mock.patch.object(vaccines, "network_due", lambda: False), \
                mock.patch.object(vaccines, "decoy_due", lambda: True), \
                mock.patch.object(response, "record", lambda e: None):
            vaccines.update_safely()
        self.assertEqual(vaccines._load().get("decoy_last_check"), NOW.isoformat(timespec="seconds"))


# ── 07-#10 ───────────────────────────────────────────────────────────────────
class Expiry(_Base):
    def test_a_naive_expiry_is_utc_and_does_not_silence_the_rest(self):
        config.write_json(vaccines._path(), {"applied": {
            "naive": {"version": 1, "iocs": {"ips": ["185.220.101.4"]}, "expires": "2099-01-01T00:00:00"},
            "broken": {"version": 1, "iocs": {"ips": ["no-es-una-ip"]}},
            "other": {"version": 1, "iocs": {"ips": ["185.220.101.5"]}, "expires": "2099-01-01T00:00:00+00:00"}}})
        active = vaccines._active()
        self.assertEqual(set(active["ips"]), {"185.220.101.4", "185.220.101.5"})

    def test_validate_refuses_an_unreadable_expiry_and_accepts_a_naive_one(self):
        v = {"id": "e.1", "version": 1, "description": "x", "iocs": {"ips": ["185.220.101.4"]}}
        self.assertEqual(vaccines.validate({**v, "expires": "mañana"}, [])[0], "hostile")
        self.assertEqual(vaccines.validate({**v, "expires": 12}, [])[0], "hostile")
        self.assertEqual(vaccines.validate({**v, "expires": "2099-01-01T00:00:00"}, [])[0], "valid")
        self.assertEqual(vaccines._parse("2099-01-01T00:00:00").tzinfo, timezone.utc)


if __name__ == "__main__":
    unittest.main()
