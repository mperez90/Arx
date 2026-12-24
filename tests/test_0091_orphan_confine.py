"""Piloto B, u24 (2026-11-27 → 29): rsyslog, multipathd y qemu-guest-agent, 39 h sin red de salida. Una actualización
de las 12:23 los confinó «mientras se prueba su confianza»; a las 12:44 los tres pasaron las pruebas, pero entre medias
findings.json se vació (el arnés lo borró y dejó active_blocks.json). Sin su hallazgo, `forget` no levantaba nada,
`untrusted_confinements` no los reconocía, y pasada la hora de la actualización nadie los volvía a mirar: para siempre.

Reglas:
  · el bloqueo guarda su causa (set, item): levantarlo no depende de findings.json;
  · `forget` levanta lo que contiene aunque su hallazgo ya no esté (no una cuenta bloqueada: eso es `arx unlock`);
  · un bloqueo de antes, sin causa ni hallazgo, se reconoce por su huella (`untrusted_update|ruta|paquete=versión`);
  · pasada la hora, un servicio confinado por un paquete que ya es de fiar se levanta con las reglas de dentro (misma
    versión, siempre; otra, solo si todo el servicio arrancó después). Nada nuevo se confina ahí.

Y la otra mitad del coste de u24 (M5.3): cada servicio nuevo carga su regla de DNS con una transacción de nftables, que
sube la generación; la reposición de bloqueos volvía a preguntar a nft por cada uno. Una transacción de Arx que solo
toca la cadena de DNS ya no obliga a preguntar.

Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import dnswatch, profile, response, selfprotect, sweepcache, trust  # noqa: E402

RSYSLOG = "system.slice/rsyslog.service"
VER = "8.2312.0-3ubuntu9.4"
HELD = f"untrusted_update|{RSYSLOG}|rsyslog={VER}"


def _confine(path):
    return {"tool": "confine", "exe": None, "units": [{"unit": path.rsplit("/", 1)[-1], "path": path,
                                                       "set": "confined2"}], "scopes": []}


class _State(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        self.reverted = []
        for obj, name, value in ((response, "_is_linux_root", lambda: True),
                                 (response, "_apply_revert", self.reverted.append)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def _held(self, path=RSYSLOG, pkg="rsyslog", ver=VER, verdict=False):
        f = {"sev": "high", "kind": "untrusted_update", "set": "untrusted_update", "item": f"{pkg}={ver}",
             "fp_key": f"untrusted_update|{path}|{pkg}={ver}" + ("|verdict" if verdict else ""),
             "detail": f"{path}: {pkg} {ver} se acaba de actualizar"}
        response.register_block(f, _confine(path), ttl_min=None)
        return response.fingerprint(f)


class TheBlockKeepsItsCause(_State):
    def test_the_cause_travels_with_the_block(self):
        fp = self._held()
        b = response._load_blocks()[0]
        self.assertEqual(b["cause"], {"set": "untrusted_update", "item": f"rsyslog={VER}"})
        self.assertEqual(response.untrusted_confinements(RSYSLOG, "rsyslog"),
                         [{"fp": fp, "version": VER, "applied_at": b["applied_at"]}])

    def test_without_findings_json_it_is_still_recognised(self):
        self._held()
        with mock.patch.object(response, "load_findings", side_effect=AssertionError("no hace falta")):
            self.assertEqual(len(response.untrusted_confinements(RSYSLOG, "rsyslog")), 1)

    def test_a_block_without_a_cause_is_not_given_one(self):
        response.register_block({"kind": "port_scan", "detail": "x"}, {"tool": "nft_ip", "ip": "203.0.113.9"})
        self.assertNotIn("cause", response._load_blocks()[0])


class LegacyOrphans(_State):
    """Bloqueos de antes de 0.0.9.1 (sin «cause») cuyo hallazgo ya no está: los de u24."""

    def _legacy(self, **kw):
        fp = self._held(**kw)
        blocks = response._load_blocks()
        for b in blocks:
            b.pop("cause", None)
        response._save_blocks(blocks)
        return fp

    def test_recognised_by_fingerprint_with_the_installed_version(self):
        fp = self._legacy()
        self.assertEqual([c["fp"] for c in response.untrusted_causes(RSYSLOG, {"rsyslog": VER})], [fp])

    def test_an_old_verdict_too(self):
        fp = self._legacy(verdict=True)
        self.assertEqual([c["fp"] for c in response.untrusted_causes(RSYSLOG, {"rsyslog": VER})], [fp])

    def test_not_with_another_version_package_or_service(self):
        self._legacy()
        self.assertEqual(response.untrusted_causes(RSYSLOG, {"rsyslog": "8.2312.0-3ubuntu9.5"}), [])
        self.assertEqual(response.untrusted_causes(RSYSLOG, {"libsystemd0:amd64": VER}), [])
        self.assertEqual(response.untrusted_causes("system.slice/cron.service", {"rsyslog": VER}), [])
        self.assertEqual(response.untrusted_causes(RSYSLOG, {"rsyslog": None}), [])

    def test_a_finding_of_another_kind_wins_over_the_fingerprint(self):
        # con hallazgo, manda el hallazgo: un confinamiento por otra causa no se toma por una actualización
        fp = self._legacy()
        response._save_findings({fp: {"set": "egress_profile", "item": "rsyslog→203.0.113.9"}})
        self.assertEqual(response.untrusted_causes(RSYSLOG, {"rsyslog": VER}), [])


class ForgetLiftsOrphans(_State):
    def test_lifted_although_its_finding_is_gone(self):
        fp = self._held()
        self.assertEqual(response.load_findings(), {})  # findings.json vacío, como en u24
        got = response.forget(fp)
        self.assertTrue(got and got["orphan"])
        self.assertEqual(response._load_blocks(), [])
        self.assertEqual(len(self.reverted), 1)

    def test_nothing_to_lift_is_still_none(self):
        self.assertIsNone(response.forget("0123456789"))

    def test_an_account_lock_is_not_lifted_this_way(self):
        f = {"kind": "brute_force", "fp_key": "lock|mallory", "detail": "mallory"}
        response.register_block(f, {"tool": "usermod", "user": "mallory", "uid": 1001})
        with mock.patch.object(response, "_is_account_lock", return_value=True):
            self.assertIsNone(response.forget(response.fingerprint(f)))
        self.assertEqual(len(response._load_blocks()), 1)


class AfterTheHour(_State):
    NOW = datetime(2026, 11, 29, 4, 0, tzinfo=timezone.utc)

    def _sweep(self, verdict, restarted=False, version=VER):
        s = {"unit": "rsyslog.service", "package": "rsyslog", "version": version, "libs": {}, "held": {}}
        recorded = []
        with mock.patch.object(trust, "assess_async", return_value=verdict) as aa, \
                mock.patch.object(response, "record", side_effect=recorded.append), \
                mock.patch.object(profile, "_started_after", return_value=restarted):
            found = profile._updates({RSYSLOG: s}, {}, self.NOW, check_versions=False, confined={RSYSLOG})
        return found, recorded, aa

    def test_a_trusted_package_gets_its_network_back(self):
        self._held()
        found, recorded, _ = self._sweep({"state": "done", "trusted": True})
        self.assertEqual(found, [])
        self.assertEqual(response._load_blocks(), [])
        self.assertEqual([r["kind"] for r in recorded], ["trust_confirmed"])

    def test_the_legacy_orphan_of_u24_too(self):
        self._held()
        blocks = response._load_blocks()
        blocks[0].pop("cause")
        response._save_blocks(blocks)
        self._sweep({"state": "done", "trusted": True})
        self.assertEqual(response._load_blocks(), [])

    def test_untrusted_pending_or_unfinished_stays(self):
        self._held()
        for v in ({"state": "done", "trusted": False}, {"state": "pending"},
                  {"state": "timeout", "trusted": False}):
            found, recorded, _ = self._sweep(v)
            self.assertEqual((found, recorded), ([], []), "aquí no se confina ni se alerta de nada")
            self.assertEqual(len(response._load_blocks()), 1)

    def test_another_version_only_if_the_whole_service_restarted(self):
        self._held()
        self._sweep({"state": "done", "trusted": True}, restarted=False, version="8.2312.0-3ubuntu9.5")
        self.assertEqual(len(response._load_blocks()), 1, "en memoria sigue la versión no fiable")
        self._sweep({"state": "done", "trusted": True}, restarted=True, version="8.2312.0-3ubuntu9.5")
        self.assertEqual(response._load_blocks(), [])

    def test_a_service_that_is_not_confined_costs_nothing(self):
        s = {"unit": "rsyslog.service", "package": "rsyslog", "version": VER, "libs": {}, "held": {}}
        with mock.patch.object(response, "untrusted_causes") as uc, mock.patch.object(trust, "assess_async") as aa:
            profile._updates({RSYSLOG: s}, {}, self.NOW, check_versions=False, confined=set())
        uc.assert_not_called()
        aa.assert_not_called()


class OwnTransactionKeepsTheGate(unittest.TestCase):
    """M5.3 con una transacción propia en medio (la regla de DNS de un servicio nuevo)."""

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        response._kernel_verified.update(gen=None, sig=None, at=0.0)
        self.calls, self.gen = [], [7]

        def run(argv, **kw):
            self.calls.append(" ".join(argv))
            if argv[:2] == ["nft", "-f"] or argv[:3] == ["nft", "add", "rule"]:
                self.gen[0] += 1  # toda transacción sube la generación

            class R:
                stdout, stderr, returncode = "", "", 0
            return R()
        for obj, name, value in ((response, "_is_linux_root", lambda: True), (response, "_nft_available", lambda: True),
                                 (response, "_nft_setup", lambda: True), (response, "_nft_setup_confine", lambda: True),
                                 (response, "_ruleset_generation", lambda: self.gen[0]),
                                 (response.subprocess, "run", run), (dnswatch.subprocess, "run", run),
                                 (response.os.path, "isdir", lambda p: True),
                                 (selfprotect, "_cg_stat", lambda p, *a, **k: os.stat("/")),
                                 (response, "_pin_confinement", lambda *a: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        response.register_block({"detail": "rsyslog"}, _confine(RSYSLOG), ttl_min=None)

    def _asked(self):
        n = len(self.calls)
        sweepcache.begin_sweep()
        try:
            response.restore_kernel_blocks()
        finally:
            sweepcache.end_sweep()
        return len(self.calls) - n

    def test_a_dns_rule_of_arx_does_not_make_it_ask_again(self):
        self.assertGreater(self._asked(), 0)
        dnswatch._load(["system.slice/arx-piloto-tick.service"], flush=False)
        self.assertEqual(self.gen[0], 8)
        self.assertEqual(self._asked(), 0)

    def test_a_flush_alone_carries_nothing(self):
        # vaciar una cadena ya vacía no sube la generación: un +1 ajeno entre medias no puede pasar por nuestro
        self._asked()

        def flush_and_theirs(argv, **kw):
            self.gen[0] += 1  # la de otro, en el hueco

            class R:
                stdout, stderr, returncode = "", "", 0
            return R()
        with mock.patch.object(dnswatch.subprocess, "run", flush_and_theirs):
            dnswatch._load([], flush=True)
            dnswatch._nft("flush", "chain", "inet", "arx", dnswatch.CHAIN)
        self.assertGreater(self._asked(), 0)

    def test_someone_elses_transaction_in_between_does(self):
        self._asked()

        def theirs_too():
            self.gen[0] += 2  # la nuestra y otra que se coló

            class R:
                returncode = 0
            return R()
        response.own_change(theirs_too)
        self.assertGreater(self._asked(), 0)

    def test_a_failed_transaction_is_not_carried(self):
        self._asked()

        def failed():
            self.gen[0] += 1

            class R:
                returncode = 1
            return R()
        response.own_change(failed)
        self.assertGreater(self._asked(), 0)

    def test_nothing_verified_before_nothing_carried(self):
        def ours():
            self.gen[0] += 1

            class R:
                returncode = 0
            return R()
        response.own_change(ours)
        self.assertIsNone(response._kernel_verified["gen"])

    def test_the_generation_wraps_skipping_zero(self):
        self.gen[0] = 0xFFFFFFFF
        response._kernel_verified.update(gen=0xFFFFFFFF)

        def ours():
            self.gen[0] = 1

            class R:
                returncode = 0
            return R()
        response.own_change(ours)
        self.assertEqual(response._kernel_verified["gen"], 1)


if __name__ == "__main__":
    unittest.main()
