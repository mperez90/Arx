"""0.1.2 · lim-red, L2-10: lo que solo tiene SYN (un escaneo, o una vacuna vista solo en la pista de SYN) no sale de
este host por NINGUNA vía: AbuseIPDB (también si alguien llama al sumidero directamente), CrowdSec, los indicadores de
`forensics` y la red de Arx. Cualquiera manda un SYN con la IP de otro."""
import json
import os
import shutil
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx import config  # noqa: E402
from arx.export import sinks  # noqa: E402
from arx.modules import forensics, intel, netreport, response  # noqa: E402
from unittest import mock  # noqa: E402

VICTIM = "203.0.114.7"   # pública a efectos de ipaddress (no es de documentación)


def _scan():
    return {"kind": "port_scan", "sev": "high", "target": {"ip": "8.8.4.5", "ports": [22, 80, 443]}}


def _vaccine_syn():
    return {"kind": "intel_ip", "sev": "high", "target": {"ip": "8.8.4.6", "rule": "vaccine", "syn_only": True}}


class SynOnlyStaysHome(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "config")
        self.addCleanup(self._restore)
        self.queued = []
        self._enq, self._settings = intel._enqueue, intel.settings
        intel._enqueue = self.queued.append
        intel.settings = lambda cfg=None: {"enabled": True, "report": True, "daily_checks": 500}

    def _restore(self):
        intel._enqueue, intel.settings = self._enq, self._settings
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_abuseipdb_sink_refuses_syn_only_even_when_called_directly(self):
        # el freno estaba solo en quien llama (response); el sumidero lo aceptaba si alguien lo llamaba por otra vía
        self.assertTrue(response.syn_only(_scan()))
        self.assertFalse(intel.queue_report(_scan()))
        self.assertFalse(intel.queue_report(_vaccine_syn()))
        self.assertEqual(self.queued, [])
        # lo que sí completó el saludo (fuerza bruta) sigue saliendo
        self.assertTrue(intel.queue_report({"kind": "auth_bruteforce", "target": {"ip": "8.8.4.7",
                                                                                    "service": "ssh"}}))
        self.assertEqual(len(self.queued), 1)

    def test_abuseipdb_report_refuses_syn_only(self):
        calls = []
        self.assertFalse(intel.report(_scan(), http=lambda *a, **k: calls.append(a) or (200, {})))
        self.assertEqual(calls, [])

    def test_crowdsec_never_gets_syn_only(self):
        sink = sinks.CrowdsecSink({"name": "cs", "type": "crowdsec", "machine_id": "m"})
        for f in (_scan(), _vaccine_syn()):
            self.assertIsNone(sink.alert({**f, "at": "2026-12-14T00:00:00", "action": {"applied": True}}))

    def test_indicators_skip_syn_only(self):
        config.state_dir().mkdir(parents=True, exist_ok=True)
        with open(response._incidents_path(), "w", encoding="utf-8") as fh:
            for f in (_scan(), _vaccine_syn()):
                fh.write(json.dumps({"at": "2026-12-14T00:00:00", "kind": "contained", "finding_kind": f["kind"],
                                     "sev": "high", "detail": f"blocked {f['target']['ip']}",
                                     "target": f["target"]}) + "\n")
        got = forensics.indicators()
        self.assertNotIn("8.8.4.6", got["ips"])
        self.assertNotIn("8.8.4.5", got["ips"])

    def test_network_report_never_built_from_a_scan_block(self):
        self.assertIsNone(netreport.build({"kind": "port_scan", "revert": {"tool": "nft_scan", "ip": "8.8.4.5"}}))


if __name__ == "__main__":
    unittest.main()
