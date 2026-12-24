"""0.1.2 · alta12 (1 y 2): con cualquier huella de que este servidor ya tuvo cuentas (o un Arx anterior), no se crea una
«primera» cuenta libre: el superadmin vuelve con sus 12 palabras, que comprueba el gate, o se empieza de nuevo a la
vista (--start-over), que no vale mientras alguien pueda comprobarlas. «Lo más estricto» al arrancar el gate, solo donde
hubo cuentas; y la primera cuenta no se crea si el gate no puede guardar su estado.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_gate import _Gate  # noqa: E402
import _fakeproc  # noqa: E402

NEW_KEY = "otra frase larga para volver, la nueva"


class Base(unittest.TestCase):
    def setUp(self):
        from _core_fixture import _isolate
        _isolate(self)
        self.recorded, self.told = [], []
        for p in (mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: self.recorded.append((kind, sev))),
                  mock.patch.object(accounts, "_notify", lambda text: self.told.append(text)),
                  mock.patch.object(accounts, "start_installed_gate", lambda wait_s=15.0: False)):
            p.start()
            self.addCleanup(p.stop)


class TheTracesOfAGovernedServer(Base):
    def test_a_new_server_has_none(self):
        self.assertEqual(accounts.governed_traces(), [])
        self.assertFalse(accounts.ever_governed())

    def test_each_trace_by_its_name(self):
        cfg = config.load_config_disk()
        cfg["accounts_since"] = "2026-12-01T00:00:00Z"
        config.save_config(cfg)
        self.assertIn("accounts_since", accounts.governed_traces())
        config.write_json(config.state_dir() / accounts.GATE_STATE,
                          {"governs": True, "accounts_photo": {"accounts": {"ana": {}}},
                           "photos": {"config": {"accounts": {"require_key": True}}}})
        got = accounts.governed_traces()
        for t in ("governs", "gate_photo", "retained_config"):
            self.assertIn(t, got)

    def test_account_events_in_the_sealed_log(self):
        from arx.modules import response
        response.record({"kind": "account_created", "sev": "med", "detail": "x"})
        self.assertIn("sealed_log", accounts.governed_traces())

    def test_the_tpm_counter_that_no_state_here_explains(self):
        from arx import tpmseal
        with mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "_nv_seen", lambda: 7):
            self.assertIn("tpm_counter", accounts.governed_traces())
            self.assertNotIn("tpm_counter", accounts.governed_traces(scope="accounts"))
            config.write_json(config.state_dir() / accounts.GATE_STATE, {"tpm": {"nv": 7}})
            with mock.patch.object(tpmseal, "state_open", lambda name, d: ("ok", {})):
                self.assertNotIn("tpm_counter", accounts.governed_traces())   # el de esta instalación
        with mock.patch.object(tpmseal, "available", lambda: True), mock.patch.object(tpmseal, "_nv_seen", lambda: None):
            self.assertIn("tpm_unknown", accounts.governed_traces())

    def test_sets_nobody_alive_holds(self):
        from arx.modules import bpflsm
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-1"]), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: "orphan"):
            self.assertIn("pinned_sets", accounts.governed_traces())
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-1"]), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: None):
            self.assertNotIn("pinned_sets", accounts.governed_traces())   # el del gate vivo


class NoFreeFirstAccount(Base):
    def setUp(self):
        super().setUp()
        cfg = config.load_config_disk()
        cfg["accounts_since"] = "2026-12-01T00:00:00Z"   # tuvo cuentas; accounts.json, vacío
        config.save_config(cfg)

    def test_init_refuses_and_says_how(self):
        ok, why, _s, _w = accounts.init_superadmin("nuevo", "N", NEW_KEY)
        self.assertFalse(ok)
        self.assertIn("12", why)
        self.assertIn("--start-over", why)
        self.assertEqual(accounts.load()["accounts"], {})

    def test_start_over_is_critical_and_told(self):
        with mock.patch.object(accounts, "gate_state", lambda: "none"):
            ok, why, _s, _w = accounts.init_superadmin("nuevo", "N", NEW_KEY, start_over=True)
        self.assertTrue(ok, why)
        self.assertIn(("accounts_start_over", "crit"), self.recorded)
        self.assertTrue(self.told)

    def test_start_over_is_closed_while_a_gate_governs(self):
        for state in ("rules", "silent"):
            with mock.patch.object(accounts, "gate_state", lambda state=state: state):
                ok, why, _s, _w = accounts.init_superadmin("nuevo", "N", NEW_KEY, start_over=True)
            self.assertFalse(ok, state)
            self.assertEqual(accounts.load()["accounts"], {})

    def test_start_over_is_closed_with_the_photo_and_the_gate_silent(self):
        config.write_json(config.state_dir() / accounts.GATE_STATE, {"accounts_photo": {"accounts": {"ana": {}}}})
        with mock.patch.object(accounts, "gate_state", lambda: "none"):
            ok, why, _s, _w = accounts.init_superadmin("nuevo", "N", NEW_KEY, start_over=True)
        self.assertFalse(ok)
        self.assertIn("arx-gate", why)

    def test_the_installed_gate_is_started_before_deciding(self):
        started = []
        with mock.patch.object(accounts, "start_installed_gate", lambda wait_s=15.0: started.append(1) or True), \
                mock.patch.object(accounts, "gate_state", lambda: "rules"):
            ok, _why, _s, _w = accounts.init_superadmin("nuevo", "N", NEW_KEY, start_over=True)
        self.assertFalse(ok)
        self.assertTrue(started)

    def test_setup_answers_without_start_over_stop_before_anything(self):
        from arx.modules import setup
        path = os.path.join(config.config_dir(), "respuestas.json")
        os.makedirs(config.config_dir(), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write('{"admin_name": "nuevo", "admin_key": "%s"}' % NEW_KEY)
        os.chmod(path, 0o600)
        with self.assertRaises(SystemExit) as e:
            setup.load_answers(path)
        self.assertIn("--start-over", str(e.exception))


@_fakeproc.isolated
class TheSuperadminComesBackWithItsWords(_Gate):
    """accounts.json vacío y sin su marca, con el gate gobernando: las 12 palabras del superadmin, que comprueba el
    gate con su foto; accounts.json vuelve de la foto y la cuenta, con clave, código y semilla nuevos."""

    def setUp(self):
        super().setUp()
        self.start()
        cfg = config.load_config_disk()
        cfg.pop("accounts_since", None)
        with accounts.unannounced():
            config.save_config(cfg)
            accounts._save({"accounts": {}}, vouch=False)

    def test_no_free_first_account(self):
        ok, why, _s, _w = accounts.init_superadmin("intruso", "I", NEW_KEY)
        self.assertFalse(ok)
        self.assertEqual(accounts.load()["accounts"], {})

    def test_the_words_bring_back_the_accounts(self):
        ok, why, secret, seed = accounts.reclaim("mperez", " ".join(self.seed), NEW_KEY)
        self.assertTrue(ok, why)
        got = accounts.load()["accounts"]
        self.assertEqual(set(got), {"mperez", "ana", "luis"})
        self.assertEqual(got["mperez"]["status"], "pending")
        self.assertTrue(secret)
        self.assertNotEqual(seed, self.seed)
        self.assertIn("accounts_reclaimed", self.records)
        self.assertTrue(self.sent)

    def test_wrong_words_bring_back_nothing(self):
        words = list(self.seed)
        words[0], words[1] = words[1], words[0]
        ok, why, _s, _w = accounts.reclaim("mperez", " ".join(words), NEW_KEY)
        self.assertFalse(ok)
        self.assertEqual(accounts.load()["accounts"], {})

    def test_another_account_s_words_do_not_rebuild_it(self):
        with mock.patch.object(self.k, "_disk_has_accounts", lambda: False):
            r = self.ask({"op": "authorize", "account": "ana", "perm": "self", "seed": "x " * 12,
                          "action": "account reclaim"})
        self.assertFalse(r and r.get("ok"))

    def test_start_over_is_closed(self):
        ok, why, _s, _w = accounts.init_superadmin("intruso", "I", NEW_KEY, start_over=True)
        self.assertFalse(ok)
        self.assertIn("12", why)


@_fakeproc.isolated
class TheFirstAccountNeedsAGateThatCanSave(_Gate):
    def setUp(self):
        super().setUp()
        self.start()

    def test_erofs_and_enospc_stop_setup_with_the_way_out(self):
        from arx.modules import setup
        for code, fix in ((errno.EROFS, "drop-in"), (errno.ENOSPC, "df -h /var/lib/arx")):
            with mock.patch.object(accounts, "start_installed_gate", lambda wait_s=15.0: True), \
                    mock.patch.object(config, "write_json", side_effect=OSError(code, os.strerror(code))):
                why = setup.gate_cannot_save()
            self.assertIn(errno.errorcode[code], why)
            self.assertIn(fix, why)
            self.k.auth_unsaved = None
        with mock.patch.object(accounts, "start_installed_gate", lambda wait_s=15.0: True):
            self.assertIsNone(setup.gate_cannot_save())


class TheStrictestIsForWhereThereWereAccounts(Base):
    """Un primer arranque del gate que no pudo escribir su estado deja rastros (su llave, la nota del registro): al
    siguiente, sin cuentas ni marcas, el gate toma lo que contestó root; donde hubo cuentas, lo más estricto."""

    def setUp(self):
        super().setUp()
        cfg = config.load_config_disk()
        cfg.setdefault("accounts", {})["require_key"] = False   # lo que contestó root en setup
        config.save_config(cfg)
        for p in (mock.patch.object(selfprotect, "_state_traces", lambda: True),
                  mock.patch("arx.tpmseal.state_missing", lambda name: "empty"),
                  mock.patch("arx.tpmseal.available", lambda: False)):
            p.start()
            self.addCleanup(p.stop)

    def test_never_governed_takes_what_root_answered(self):
        self.assertEqual(selfprotect._missing_verdict(), "empty")
        self.assertIs(selfprotect.gate_config()["accounts"]["require_key"], False)

    def test_governed_takes_the_strictest(self):
        cfg = config.load_config_disk()
        cfg["accounts_since"] = "2026-12-01T00:00:00Z"
        config.save_config(cfg)
        self.assertEqual(selfprotect._missing_verdict(), "gone")
        self.assertIs(selfprotect.gate_config()["accounts"]["require_key"], True)


class EachAccountAndItsWayBack(Base):
    """alta12 (3): las cuentas que no casan con lo que guarda el gate, y «previous»: el aviso nombra cada cuenta y la
    orden que la recupera."""

    def test_accounts_changed_while_stopped(self):
        got = selfprotect.findings([{"at": 1.0, "action": "self_state_tampered", "file": "accounts",
                                     "what": ["ana", "luis"], "while_stopped": True}])
        why = got[0]["why"]
        self.assertIn("sudo arx account recover ana", why)
        self.assertIn("sudo arx account recover luis", why)

    def test_previous_names_each_account(self):
        accounts._save({"accounts": {"ana": {"role": "superadmin"}, "luis": {"role": "subadmin"}}}, vouch=False)
        for e in ({"at": 1.0, "action": "self_state_previous"}, {"at": 1.0, "action": "self_state_previous", "counter": 9}):
            why = selfprotect.findings([e])[0]["why"]
            self.assertIn("sudo arx account recover ana", why)
            self.assertIn("sudo arx account recover luis", why)


if __name__ == "__main__":
    unittest.main()
