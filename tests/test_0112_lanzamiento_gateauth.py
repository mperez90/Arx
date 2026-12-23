"""0.1.2 · lanzamiento (lab de reinicios de arx-gate): el gate no da su propia escritura de gate-auth.json por la de
otro. Escribir el estado y apuntar su huella iban fuera del cerrojo que toma el repaso (watch_auth_file): un repaso en
medio leía el fichero ya escrito con la huella de antes (crítico «cambió sin una cuenta de Arx detrás»).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import threading  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from _cuentas_fake import KEY, _Gate  # noqa: E402

from arx import accounts, config  # noqa: E402


class TheGateDoesNotTakeItsOwnWriteForAForeignOne(_Gate):
    def sync_watch(self):
        """Como en Keeper.sync: el repaso de ficheros, con el cerrojo del estado."""
        with self.k.state_lock:
            self.k.watch_auth_file()

    def test_a_check_while_it_writes_its_state(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")             # el estado ya escrito una vez
        real, watcher = config.write_json, []

        def write_json(path, *a, **kw):
            out = real(path, *a, **kw)
            if str(path).endswith(accounts.GATE_STATE) and not watcher:
                t = threading.Thread(target=self.sync_watch, daemon=True)   # el repaso, en su hilo
                watcher.append(t)
                t.start()
                t.join(0.3)
            return out
        with mock.patch.object(config, "write_json", write_json):
            self.k.auth.setdefault("counters", {})["mperez"] = 10 ** 9       # algo que cambia el fichero
            self.assertTrue(self.k._persist_auth())
        watcher[0].join(5)
        self.assertFalse(watcher[0].is_alive())
        self.assertEqual(self.tampered(), [])

    def test_the_set_of_the_gate_is_kept(self):
        """rev-lanzamiento2 (s13): el conjunto del gate (gatepin N5) va en su estado: el gate siguiente de este arranque
        solo acepta ese."""
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")
        rec = {"name": "arx-sec-77", "ids": [11, 12], "boot": "b0b0"}
        self.k.auth["set"] = rec
        self.assertTrue(self.k._persist_auth())
        self.assertEqual(config.read_json(config.state_dir() / accounts.GATE_STATE, {}).get("set"), rec)

    def test_a_foreign_write_is_still_noticed(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")
        d = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        d["counters"] = {}
        config.write_json(config.state_dir() / accounts.GATE_STATE, d)
        self.k.watch_auth_file()
        self.assertEqual([e.get("file") for e in self.tampered()], ["gate-auth.json"])
