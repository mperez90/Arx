"""0.1.2 · canarios (idea A): de punta a punta y entre lenguajes. El Worker de VERDAD (JavaScript, con su D1 emulada
sobre node:sqlite) en un servidor local; Arx (Python) registra y planta contra él; alguien dispara el cebo con una
petición HTTP; la autoridad (Python) exporta del Worker los ecos sellados y publica el canal en el Worker; Arx lo baja,
abre su eco y abre el hallazgo crítico. Nada simulado entre las piezas: solo el reloj es el de verdad y el sitio es
127.0.0.1. Se salta sin un Node con node:sqlite sin bandera (22.13+)."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
sys.path.insert(0, os.path.join(HERE, "..", "tools", "network"))

import authority  # noqa: E402

from arx import consensus, ed25519  # noqa: E402
from arx.modules import canaries, canaryecho as ce, canaryops  # noqa: E402

ZONE = "example-echo.net"
SERVE = os.path.join(HERE, "..", "tools", "network-worker", "test", "lib", "serve.mjs")
MASTER = hashlib.sha256(b"e2e-master").digest()
MASTER_PUB = ed25519.public_key(MASTER).hex()
NAS = hashlib.sha256(b"e2e-nas").digest()
NAS_PUB = ed25519.public_key(NAS).hex()


def _node_ok() -> bool:
    node = shutil.which("node")
    if not node:
        return False
    try:
        v = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=10).stdout.strip().lstrip("v")
        major, minor = (int(x) for x in v.split(".")[:2])
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    # node:sqlite sin bandera: 22.13+ en la rama 22, 23.4+ en la 23, y todo desde la 24
    return (major, minor) >= (24, 0) or (major == 23 and minor >= 4) or (major == 22 and minor >= 13)


@unittest.skipUnless(_node_ok(), "sin Node con node:sqlite sin bandera (22.13+)")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        cli = mock.patch.dict(canaryops._cli, {"on": False})   # aquí se es el guardián, no una orden de otra prueba
        cli.start()
        self.addCleanup(cli.stop)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            os.makedirs(os.environ[k], exist_ok=True)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        for p in (mock.patch.object(ce, "_machine", return_value="m1"),
                  mock.patch("arx.modules.sensors.ensure_audit_rules", return_value=True)):
            p.start()
            self.addCleanup(p.stop)
        self.proc = subprocess.Popen(["node", "--no-warnings", SERVE, NAS_PUB, ZONE, "6"], stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(self._stop)
        line = self.proc.stdout.readline().strip()
        if not line.isdigit():
            self.skipTest("el Worker local no arrancó")
        self.port = int(line)
        self.url = f"http://127.0.0.1:{self.port}"
        self.delegation = os.path.join(self.tmp, "delegation.json")
        nb = datetime.now(timezone.utc) - timedelta(days=1)
        with open(self.delegation, "w") as f:
            json.dump(consensus.seal({"ctx": "arx-delegation-v1", "kind": "network-delegation", "net": "lab",
                                      "network_key": NAS_PUB, "serial": 1, "not_before": nb.isoformat(),
                                      "not_after": (nb + timedelta(days=20)).isoformat()}, MASTER), f)
        self.auth = authority.Authority(os.path.join(self.tmp, "auth"), "lab", worker=self.url, secret=NAS,
                                        delegation=self.delegation, out=os.path.join(self.tmp, "public"),
                                        master=MASTER_PUB, get=lambda url: b"{}", resolve=lambda *a, **k: [],
                                        log=lambda m: None, canary_zone=[ZONE], canary_pow_bits=6)
        self.addCleanup(self.auth.close)
        self.cfg = {"network": {"net": "lab"}, "canaries": {"echo_url": self.url}}
        self.home = os.path.join(self.tmp, "home", "alice")
        os.makedirs(self.home)

    def _stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc.stdout.close()

    def trigger(self, host: str, ua: str, ip: str) -> int:
        req = urllib.request.Request(f"{self.url}/backups/?list-type=2", headers={
            "Host": host, "User-Agent": ua, "X-Test-IP": ip, "X-Arx-Lab-Attrs": f"64500,NL,{ip}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:  # noqa: S310 - 127.0.0.1
                return r.status
        except urllib.error.HTTPError as e:
            e.close()
            return e.code

    def test_a_stolen_bait_used_elsewhere_comes_back_to_its_owner(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.assertEqual(ce.sync(self.cfg, master=MASTER_PUB)["planted"], 0)   # aún sin canal: nada se escribe
        self.auth.cycle()                                                    # la autoridad publica la zona
        r = ce.sync(self.cfg, master=MASTER_PUB)
        self.assertEqual(r["planted"], 1, r)
        c = [x for x in canaries._load()["canaries"] if x.get("echo")][0]
        with open(c["path"]) as f:
            endpoint = [ln for ln in f.read().splitlines() if ln.startswith("endpoint_url")][0].split("= ")[1]
        host = endpoint.split("//", 1)[1]
        # el atacante prueba la credencial desde su máquina; y alguien prueba un token que no existe: misma respuesta
        self.assertEqual(self.trigger(host, "aws-cli/2.15.0 Python/3.11", "203.0.113.9"), 403)
        self.assertEqual(self.trigger(f"{os.urandom(16).hex()}.{ZONE}", "curl/8", "198.18.0.1"), 403)
        time.sleep(1)
        self.auth.cycle()                                                    # exporta el sobre y lo publica
        r = ce.sync(self.cfg, master=MASTER_PUB, now=time.time() + ce.SYNC_EVERY_S)
        self.assertEqual(r["echoes"], 1, r)
        f = [x for x in canaries.check() if x["kind"] == "canary_echo"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("AS64500", f[0]["detail"])
        self.assertEqual(f[0]["target"]["from_ip"], "203.0.113.9")
        self.assertIn("aws", f[0]["why"])
        # la siguiente vuelta, sin cambios en las páginas: el índice sí, las páginas no se vuelven a bajar (H9)
        self.assertEqual(ce.sync(self.cfg, master=MASTER_PUB, now=time.time() + 2 * ce.SYNC_EVERY_S)["echoes"], 0)


if __name__ == "__main__":
    unittest.main()
