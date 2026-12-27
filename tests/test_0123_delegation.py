"""rc11 · entregable 2: la llave de la red, su delegación y la renovación de las dos con UNA lectura de la maestra.

El script de renovación se ejecuta de verdad (bash), con un `security` y un `ssh` de mentira en el PATH.

Corre con: python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib
import io
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
for part in ("src", os.path.join("tools", "vaccines"), os.path.join("tools", "network")):
    sys.path.insert(0, os.path.join(ROOT, part))

import authority  # noqa: E402
import feed  # noqa: E402

from arx import consensus, ed25519  # noqa: E402

MASTER = bytes(range(32))
MASTER_PUB = ed25519.public_key(MASTER).hex()
DECOY_PUB = ed25519.public_key(b"d" * 32).hex()
REVIEWER_PUB = ed25519.public_key(b"\x07" * 32).hex()
NETWORK = b"n" * 32
NETWORK_PUB = ed25519.public_key(NETWORK).hex()


class Producer(unittest.TestCase):

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)

    def test_the_network_key_is_a_private_file_the_authority_can_load(self):
        self.assertEqual(feed.main(["network-keygen", "--out", self.d]), 0)
        path = os.path.join(self.d, "arx-network.key")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(len(authority.load_key(path)), 32)
        with self.assertRaises(FileExistsError):                       # nunca pisa una que ya existe
            feed.main(["network-keygen", "--out", self.d])

    def test_a_network_delegation_says_its_kind_and_its_net(self):
        d = consensus.unseal(feed.delegate(MASTER, NETWORK_PUB, 30, 2, kind="network", net="lab"), MASTER_PUB)
        self.assertEqual((d["kind"], d["net"], d["network_key"], d["serial"]),
                         ("network-delegation", "lab", NETWORK_PUB, 2))
        self.assertEqual(d["ctx"], "arx-delegation-v1")
        self.assertNotIn("decoy_key", d)

    def test_the_decoy_delegation_is_the_same_as_before(self):
        d = consensus.unseal(feed.delegate(MASTER, DECOY_PUB, 30, 1), MASTER_PUB)
        self.assertEqual(sorted(d), ["decoy_key", "kind", "not_after", "not_before", "serial"])
        self.assertEqual(d["kind"], "decoy-delegation")

    def test_never_more_than_thirty_days_nor_a_bad_key_kind_or_net(self):
        for args, kw in (((NETWORK_PUB, 31, 1), dict(kind="network")), ((NETWORK_PUB, 30, 0), dict(kind="network")),
                         (("zz", 30, 1), dict(kind="network")), ((NETWORK_PUB, 30, 1), dict(kind="auto")),
                         ((NETWORK_PUB, 30, 1), dict(kind="network", net="staging"))):
            with self.assertRaises(ValueError, msg=(args, kw)):
                feed.delegate(MASTER, *args, **kw)


class NetworkKeys(unittest.TestCase):
    """El alta de las llaves del relevo y de quien revisa, con un llavero de mentira."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.chain = {}
        for patch in (mock.patch.object(feed.subprocess, "run", self.security),
                      mock.patch.object(feed.sys, "platform", "darwin")):
            patch.start()
            self.addCleanup(patch.stop)

    def security(self, argv, **kw):
        item = argv[argv.index("-s") + 1], argv[argv.index("-a") + 1]
        if argv[1] == "add-generic-password":
            self.chain[item] = argv[argv.index("-w") + 1]
        found = item in self.chain
        return subprocess.CompletedProcess(argv, 0 if found else 44, self.chain.get(item, "") + "\n", "")

    def run_it(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(feed.main(["network-keys", "--out", self.d]), 0)
        return out.getvalue()

    def test_one_command_makes_both_and_repeating_it_shows_the_same(self):
        first = self.run_it()
        path = os.path.join(self.d, "arx-relay.key")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path) as f:
            relay = f.read().strip()
        reviewer = self.chain[("arx-network-review", "reviewer")]
        for name, key in (("RELAY_PUB", relay), ("REVIEWER_PUB", reviewer)):
            self.assertIn(f"{name}={ed25519.public_key(bytes.fromhex(key)).hex()}\n", first)
            self.assertNotIn(key, first)
        self.assertEqual(self.run_it(), first)
        os.remove(path)                                                  # y si falta una, hace solo esa
        again = self.run_it()
        self.assertEqual(again.splitlines()[-1], first.splitlines()[-1])
        self.assertNotEqual(again.splitlines()[-2], first.splitlines()[-2])

    def test_a_withdrawn_reviewer_key_is_listed_and_not_delegated_again(self):
        sealed = feed.revocations(MASTER, reviewer_revoked=[REVIEWER_PUB])
        after = feed.revocations(MASTER, previous=sealed)
        self.assertEqual(consensus.unseal(after, MASTER_PUB)["reviewer_revoked"], [REVIEWER_PUB])
        path, ledger = os.path.join(self.d, "rev.json"), os.path.join(self.d, "ledger.json")
        feed._write_json(path, after)
        revoked = feed.revoked_keys(ledger, path, MASTER_PUB)
        with self.assertRaisesRegex(ValueError, "revoked"):
            feed.delegate(MASTER, REVIEWER_PUB, 30, 1, kind="reviewer", revoked=revoked)


class Renewal(unittest.TestCase):
    """renew-delegation.sh de verdad, con un llavero y un NAS de mentira."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        self.bin, self.home, self.nas = (os.path.join(self.d, x) for x in ("bin", "home", "nas"))
        for x in (self.bin, self.nas):
            os.makedirs(x)
        self.conf_dir = os.path.join(self.home, "Library", "Application Support", "arx-vaccines")
        os.makedirs(self.conf_dir)
        self.calls = os.path.join(self.d, "calls")
        self.script("security", f'echo "security $*" >> "{self.calls}"\necho {MASTER.hex()}\n')
        # el ssh de mentira ejecuta aquí la orden remota (el último argumento) con la entrada que le llega
        self.script("ssh", f'echo "ssh $*" >> "{self.calls}"\nfor last; do :; done\nexec sh -c "$last"\n')

    def script(self, name, body):
        path = os.path.join(self.bin, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\n" + body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)

    def conf(self, **values):
        base = {"NAS_PUB": DECOY_PUB, "NAS_SSH": '"-i k claudeadmin@nas"', "NAS_PATH": f'"{self.nas}/delegation.json"',
                "PYTHON": f'"{sys.executable}"'}
        base.update(values)
        with open(os.path.join(self.conf_dir, "renew.conf"), "w") as f:
            f.write("".join(f"{k}={v}\n" for k, v in base.items() if v is not None))

    def renew(self):
        env = {**os.environ, "HOME": self.home, "PATH": self.bin + os.pathsep + os.environ["PATH"]}
        return subprocess.run(["bash", os.path.join(ROOT, "tools", "vaccines", "renew-delegation.sh")], env=env,
                              capture_output=True, text=True, timeout=120).returncode

    def log(self):
        with open(os.path.join(self.conf_dir, "renew.log")) as f:
            return f.read()

    def called(self, what):
        if not os.path.exists(self.calls):
            return []
        with open(self.calls) as f:
            return [line for line in f.read().splitlines() if line.startswith(what + " ")]

    def delegation(self, name):
        with open(os.path.join(self.nas, name)) as f:
            return consensus.unseal(json.load(f), MASTER_PUB)

    def test_a_revoked_key_is_never_renewed(self):
        """0.1.2 (ia, verificación final): con la llave del NAS en el historial de retiradas, nada se firma ni se sube."""
        self.conf()
        with open(os.path.join(self.conf_dir, "revoked-keys.json"), "w") as f:
            json.dump({"keys": [DECOY_PUB]}, f)
        self.assertNotEqual(self.renew(), 0)
        self.assertFalse(os.path.exists(os.path.join(self.nas, "delegation.json")))
        self.assertIn("revoked", self.log())

    def test_without_a_network_configured_it_renews_the_decoys_as_before(self):
        self.conf()
        self.assertEqual(self.renew(), 0, self.log())
        d = self.delegation("delegation.json")
        self.assertEqual((d["kind"], d["decoy_key"], d["serial"]), ("decoy-delegation", DECOY_PUB, 1))
        self.assertEqual((len(self.called("security")), len(self.called("ssh"))), (1, 1))
        self.assertFalse(os.path.exists(os.path.join(self.nas, "network-delegation.json")))

    def test_both_delegations_with_a_single_read_of_the_master_key(self):
        self.conf(NETWORK_PUB=NETWORK_PUB, NETWORK_PATH=f'"{self.nas}/network-delegation.json"')
        self.assertEqual(self.renew(), 0, self.log())
        self.assertEqual(self.renew(), 0, self.log())
        self.assertEqual(len(self.called("security")), 2)                 # una por renovación: un «Permitir»
        n = self.delegation("network-delegation.json")
        self.assertEqual((n["kind"], n["network_key"], n["net"], n["serial"]), ("network-delegation", NETWORK_PUB, "prod", 2))
        self.assertEqual(self.delegation("delegation.json")["serial"], 2)
        # y la autoridad la acepta: es la que publicará
        made = authority.Authority(os.path.join(self.d, "state"), "prod", secret=NETWORK, master=MASTER_PUB,
                                   delegation=os.path.join(self.nas, "network-delegation.json"), log=lambda m: None)
        self.addCleanup(made.close)
        self.assertIsNotNone(made.delegation())

    def test_the_reviewer_key_is_renewed_in_the_same_read(self):
        self.conf(NETWORK_PUB=NETWORK_PUB, NETWORK_PATH=f'"{self.nas}/network-delegation.json"',
                  REVIEWER_PUB=REVIEWER_PUB, REVIEWER_PATH=f'"{self.nas}/reviewer-delegation.json"')
        self.assertEqual(self.renew(), 0, self.log())
        self.assertEqual(self.renew(), 0, self.log())
        self.assertEqual(len(self.called("security")), 2)
        d = self.delegation("reviewer-delegation.json")
        self.assertEqual((d["kind"], d["reviewer_key"], d["net"], d["serial"]),
                         ("reviewer-delegation", REVIEWER_PUB, "prod", 2))
        self.assertEqual([x for x in os.listdir(self.conf_dir) if "delegation" in x], [])
        # sin ruta, se dice y lo demás sigue
        self.conf(REVIEWER_PUB=REVIEWER_PUB)
        self.assertEqual(self.renew(), 1, self.log())
        self.assertEqual(self.delegation("delegation.json")["serial"], 3)

    def test_the_network_can_live_on_another_server(self):
        self.conf(NETWORK_PUB=NETWORK_PUB, NETWORK_PATH=f'"{self.nas}/network-delegation.json"',
                  NETWORK_SSH='"-p 2222 root@vps"')
        self.assertEqual(self.renew(), 0, self.log())
        self.assertIn("root@vps", self.called("ssh")[1])
        self.assertIn("claudeadmin@nas", self.called("ssh")[0])

    def test_a_mistake_in_the_network_settings_never_stops_the_decoy_renewal(self):
        for values in (dict(NETWORK_PUB="nope", NETWORK_PATH="/x"), dict(NETWORK_PUB=NETWORK_PUB)):
            self.conf(**values)
            self.assertEqual(self.renew(), 1, self.log())
            self.assertEqual(self.delegation("delegation.json")["kind"], "decoy-delegation")
        self.assertEqual(self.delegation("delegation.json")["serial"], 2)

    def test_nothing_is_uploaded_if_the_keychain_says_no(self):
        self.script("security", f'echo "security $*" >> "{self.calls}"\nexit 128\n')
        self.conf()
        self.assertNotEqual(self.renew(), 0)
        self.assertEqual(self.called("ssh"), [])
        self.assertEqual(os.listdir(self.nas), [])

    def test_no_secret_reaches_the_log_or_disk(self):
        self.conf(NETWORK_PUB=NETWORK_PUB, NETWORK_PATH=f'"{self.nas}/network-delegation.json"')
        self.assertEqual(self.renew(), 0, self.log())
        for folder in (self.conf_dir, self.nas):
            for name in os.listdir(folder):
                with open(os.path.join(folder, name), "rb") as f:
                    self.assertNotIn(MASTER.hex().encode(), f.read(), name)
        self.assertEqual([x for x in os.listdir(self.conf_dir) if ".json" in x or x.endswith(".part")], [])


if __name__ == "__main__":
    unittest.main()
