"""0.1.2 · alta12 (5): en un servidor actualizado (con cuentas y sin accounts.require_key), arx doctor, arx status y el
resumen tras actualizar proponen la llave, con la orden exacta. Nunca se pone solo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from _core_fixture import _isolate, setUpModule, tearDownModule  # noqa: E402,F401


class TheKeyIsProposedNeverSet(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import accounts, config
        self.a, self.c = accounts, config
        ok, why, _secret, _seed = accounts.init_superadmin("ana", "Ana", "frase larga del dueño, la de siempre")
        self.assertTrue(ok, why)
        cfg = config.load_config_disk()
        cfg.get("accounts", {}).pop("require_key", None)   # como un servidor de antes de la 0.1.2
        config.save_config(cfg)

    def with_key(self):
        d = self.a.load()
        d["accounts"]["ana"]["keys"] = [{"id": "k1", "blob": "ssh-ed25519 AAAA", "name": "portátil"}]
        self.a._save(d, vouch=False)

    def test_the_advice_names_who_has_no_key_and_both_commands(self):
        adv = self.a.require_key_advice()
        self.assertIn("ana", adv)
        self.assertIn("sudo arx account key add", adv)
        self.assertIn("sudo arx config set accounts.require_key true", adv)
        self.with_key()
        adv = self.a.require_key_advice()
        self.assertNotIn("key add", adv)
        self.assertIn("sudo arx config set accounts.require_key true", adv)

    def test_nothing_to_propose_without_accounts_or_with_it_on(self):
        cfg = self.c.load_config_disk()
        cfg.setdefault("accounts", {})["require_key"] = True
        self.c.save_config(cfg)
        self.assertIsNone(self.a.require_key_advice())
        with mock.patch.object(self.a, "exist", lambda: False):
            self.assertIsNone(self.a.require_key_advice())

    def test_doctor_warns_with_the_command(self):
        from arx.modules import doctor
        got = doctor.check_accounts({"cfg": self.c.load_config()})
        self.assertEqual(got["status"], doctor.WARN)
        self.assertEqual(got["fix"], "sudo arx account key add")
        self.with_key()
        got = doctor.check_accounts({"cfg": self.c.load_config()})
        self.assertEqual(got["fix"], "sudo arx config set accounts.require_key true")

    def test_the_summary_after_updating_proposes_it(self):
        from arx import state_migrate
        out = io.StringIO()
        with mock.patch.object(state_migrate, "in_package_transaction", lambda: True), \
                mock.patch.object(state_migrate, "run", lambda out=None: 0), contextlib.redirect_stdout(out):
            self.assertEqual(state_migrate.command(), 0)
        self.assertIn("accounts.require_key", out.getvalue())
        self.assertIn("sudo arx account key add", out.getvalue())

    def test_status_shows_it(self):
        from arx import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.suppress(Exception):
            cli.main(["status"])
        self.assertIn("accounts.require_key", out.getvalue())

    def test_none_of_them_turns_it_on(self):
        from arx import state_migrate
        from arx.modules import doctor
        doctor.check_accounts({"cfg": self.c.load_config()})
        with mock.patch.object(state_migrate, "in_package_transaction", lambda: True), \
                mock.patch.object(state_migrate, "run", lambda out=None: 0), contextlib.redirect_stdout(io.StringIO()):
            state_migrate.command()
        self.assertIsNot((self.c.load_config().get("accounts") or {}).get("require_key"), True)


class ADowngradeSaysWhoStaysOut(unittest.TestCase):
    """Bajar a una versión que lee los códigos de secrets.json: solo vuelve el de quien firma. Antes de firmar se dice
    quién no entrará con su código y si sus 12 palabras le sirven allí (las versiones de antes leen scrypt hasta 2^15)."""

    def setUp(self):
        _isolate(self)
        from arx import accounts
        self.a = accounts
        d = {"accounts": {"ana": {"role": "superadmin", "status": "active", "seed": {"algo": "scrypt", "n": 2 ** 17}},
                          "luis": {"role": "subadmin", "status": "active", "seed": {"algo": "scrypt", "n": 2 ** 15}},
                          "baja": {"role": "subadmin", "status": "disabled", "seed": {"algo": "scrypt", "n": 2 ** 15}}}}
        accounts._save(d, vouch=False)

    def test_names_and_way_out(self):
        from arx.modules import upgrade_permit as up
        words, none = up.downgrade_lockouts("0.1.1.1")
        self.assertEqual((words, none), (["luis"], ["ana"]))
        text = up.downgrade_notice("0.1.1.1")
        self.assertIn("luis", text)
        self.assertIn("sudo arx account recover", text)
        self.assertIn("ana", text)
        self.assertNotIn("baja", text)

    def test_nothing_to_say_for_a_version_that_keeps_them_in_the_gate(self):
        from arx.modules import upgrade_permit as up
        self.assertIsNone(up.downgrade_notice("0.1.2"))


class TheSeedIsKeptAtACostOldVersionsRead(unittest.TestCase):
    """La semilla (128 bits de azar) se guarda con N=2^15: las versiones de antes de la 0.1.2 la leen (64 MiB de
    memoria). Las claves, que elige una persona, siguen con SCRYPT_N."""

    def setUp(self):
        _isolate(self)
        from arx import accounts
        self.a = accounts

    def test_the_seed_at_2_15_and_the_key_at_scrypt_n(self):
        import hashlib
        seed = self.a.new_seed("es")
        h = self.a._seed_hash(self.a.seed_entropy(" ".join(seed)))
        self.assertEqual(h["n"], 2 ** 15)
        self.assertEqual(self.a.hash_pw("una frase larga de verdad")["n"], self.a.SCRYPT_N)
        self.assertGreater(self.a.SCRYPT_N, self.a.SEED_SCRYPT_N)
        # como la lee una versión de antes: scrypt con 64 MiB como mucho
        ent = self.a.seed_entropy(" ".join(seed))
        got = hashlib.scrypt(ent.hex().encode(), salt=bytes.fromhex(h["salt"]), n=h["n"], r=8, p=1, dklen=32,
                             maxmem=64 * 1024 * 1024)
        self.assertEqual(got.hex(), h["hash"])

    def test_the_low_cost_is_only_for_a_seed(self):
        """Ni un texto ni algo que no sean los 16 bytes de una semilla pasan por el coste bajo; y en el código, la
        constante solo la usa _seed_hash."""
        import ast
        for bad in ("una clave que alguien eligió", b"corto", "a" * 32):
            with self.assertRaises(ValueError):
                self.a._seed_hash(bad)
        src = os.path.join(os.path.dirname(__file__), "..", "src", "arx")
        users = []
        for root, _dirs, files in os.walk(src):
            for f in files:
                if f.endswith(".py"):
                    with open(os.path.join(root, f), encoding="utf-8") as fh:
                        tree = ast.parse(fh.read())
                    for fn in ast.walk(tree):
                        if isinstance(fn, ast.FunctionDef) and any(isinstance(x, (ast.Name, ast.Attribute)) and
                                                                    getattr(x, "id", getattr(x, "attr", "")) ==
                                                                    "SEED_SCRYPT_N" for x in ast.walk(fn)):
                            users.append(f"{f}:{fn.name}")
        self.assertEqual(users, ["accounts.py:_seed_hash"])


class OnlyExactKeysAreFree(unittest.TestCase):
    def test_no_prefix_makes_a_key_free(self):
        from arx.modules import selfprotect
        free = lambda k, old="a", new="b", present=True: selfprotect._free_change(k, old, new, present, {})  # noqa: E731
        for k in ("lang", "telemetry.consent", "telemetry.decided_at", "telemetry.install_id"):
            self.assertTrue(free(k), k)
        for k in ("license_tier", "license", "licensed", "telemetry.endpoint", "telemetryx", "auth_wordx",
                  "ai.level.otro", "notify.webhook_url"):
            self.assertFalse(free(k), k)
        self.assertTrue(free("ai.level.high", 3, 1))
        self.assertTrue(free("auth_word.hash", "x", None, present=False))


if __name__ == "__main__":
    unittest.main()
