"""0.1.2 · cobertura-red: el barrido de la cobertura de red de punta a punta (lo que llega del hilo de NFLOG, lo que se
aprende en la base mientras madura, lo que se acepta con `arx accept`) y su sitio en el barrido del guardián."""
import os
import pwd
import shutil
import socket
import struct
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard, imds, netcover, netnew  # noqa: E402
from unittest import mock  # noqa: E402

ME = os.getuid()
CRED = b"GET /latest/meta-data/iam/security-credentials/role HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"


def packet(payload: bytes) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", 40000, 80, 1, 1, 5 << 4, 0x18, 65535, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, socket.inet_aton("10.0.0.4"),
                     socket.inet_aton("169.254.169.254"))
    return ip + tcp + payload


class Wiring(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        os.environ["ARX_STATE_DIR"] = self.tmp
        os.environ["ARX_CONFIG_DIR"] = self.tmp
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.addCleanup(os.environ.pop, "ARX_STATE_DIR", None)
        self.addCleanup(os.environ.pop, "ARX_CONFIG_DIR", None)
        imds._events.clear()
        imds._state.update(told={}, v1=None)
        netnew._recent.clear()
        # el set del núcleo (un host con Arx ya corriendo) diría la sesión de quien prueba: aquí, sin cgroup
        real = netcover._imds_cgroups
        netcover._imds_cgroups = lambda elems=None: {}
        self.addCleanup(setattr, netcover, "_imds_cgroups", real)

    def _base(self, sealed: bool, maturing: bool = False, upgraded_days: int | None = 30) -> dict:
        from datetime import datetime, timedelta, timezone
        at = datetime.now(timezone.utc) - timedelta(days=1 if maturing else 30)
        b = {"meta": {"sealed": sealed, "sealed_at": at.isoformat()}, "sets": {}}
        if upgraded_days is not None:
            b["meta"]["cobred_since"] = (datetime.now(timezone.utc) - timedelta(days=upgraded_days)).isoformat()
        baseline.save(b)
        return b

    def test_a_sealed_host_that_upgrades_learns_the_new_sets_for_seven_days(self):
        """Revisión O1: sellado hace un mes y actualizado ahora: lo que ya hacía (un backup que pide credenciales a
        los metadatos) se aprende; la ventana se cuenta desde el primer barrido de 0.1.2."""
        base = self._base(sealed=True, upgraded_days=None)
        imds.note(imds.PREFIX_OUT, ME, packet(CRED))
        self.assertEqual([f for f in netcover.sweep(base) if f["kind"] == "imds_access"], [])
        b = baseline.load()
        self.assertTrue(b["meta"].get("cobred_since"))
        self.assertIn(f"uid:{pwd.getpwuid(ME).pw_name}|cred", b["sets"].get("imds_access") or {})
        self.assertTrue(baseline.cobred_learning(b))
        b = self._base(sealed=True, upgraded_days=8)
        self.assertFalse(baseline.cobred_learning(b))

    def test_the_upgrade_window_lists_what_it_learned_once_when_it_closes(self):
        """Ronda 3 (S-N3, O-N2): lo aprendido en la ventana se anota y se lista una vez al cerrarla, como H9."""
        self._base(sealed=True, upgraded_days=1)
        netcover._state["window"] = True
        self.addCleanup(netcover._state.pop, "window", None)
        netcover._learn("imds_access", ["unit:backup.service|cred"])
        netcover._learn("ctr_runtime_socket", ["traefik"])
        b = baseline.load()
        self.assertEqual(b["meta"]["cobred_adopted"], {"imds_access": ["unit:backup.service|cred"],
                                                       "ctr_runtime_socket": ["traefik"]})
        self.assertEqual(netcover._window_closed(b, True), [])          # aún abierta
        (f,) = netcover._window_closed(b, False)
        self.assertEqual((f["kind"], f["sev"]), ("cobred_adopted", "info"))
        self.assertIn("traefik", f["detail"])
        self.assertEqual(netcover._window_closed(baseline.load(), False), [])   # una sola vez

    def test_closing_the_upgrade_window_in_the_lab_needs_an_arx_account(self):
        """Ronda 3 (lab de campo): una forma soportada de cerrar ya la ventana, autenticada, nunca sin cuenta."""
        import argparse
        from unittest import mock

        from arx import accounts, cli
        self._base(sealed=True, upgraded_days=1)
        args = argparse.Namespace(close_upgrade_window=True, auto_tick=False, cancel=False, status=False)
        with mock.patch.object(accounts, "exist", lambda: False):
            self.assertEqual(cli.cmd_learn(args), 1)
        self.assertTrue(baseline.cobred_learning(baseline.load()))
        with mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "authorize", lambda perm, action, **k: None):
            self.assertEqual(cli.cmd_learn(args), 1)
        with mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "authorize", lambda perm, action, **k: "ana" if perm == "decide" else None):
            self.assertEqual(cli.cmd_learn(args), 0)
        self.assertFalse(baseline.cobred_learning(baseline.load()))

    def test_learning_on_its_own_asks_once_and_not_at_all_over_a_sealed_baseline(self):
        import argparse
        from unittest import mock

        from arx import accounts, cli
        from arx.modules import contain, service
        args = argparse.Namespace(auto=True, auto_tick=False, cancel=False, status=False, days=3)
        role = {"role": "subadmin", "perms": ["configure"]}
        for sealed in False, True:
            self._base(sealed=sealed, upgraded_days=1)
            asked, started, over = [], [], []
            with mock.patch.object(accounts, "governed", lambda: True), \
                    mock.patch.object(accounts, "load", lambda r=role: {"accounts": {"ana": {**r, "status": "active"}}}), \
                    mock.patch.object(accounts, "authorize", lambda perm, action, **k: asked.append(perm) or "ana"), \
                    mock.patch.object(contain, "bind", lambda who: None), \
                    mock.patch.object(service, "needs_account", lambda: True), \
                    mock.patch.object(baseline, "auto_already_sealed", lambda: over.append(1) or 0), \
                    mock.patch.object(baseline, "auto_start", lambda days=None: started.append(days) or 0):
                self.assertEqual(cli.cmd_learn(args), 0)
            self.assertEqual((asked, started, over), ([], [], [1]) if sealed else (["configure"], [3], []))

    def test_credentials_asked_from_a_session_are_never_learned_in_silence(self):
        base = self._base(sealed=True, maturing=True)
        real = netcover._imds_cgroups
        netcover._imds_cgroups = lambda elems=None: {ME: f"user.slice/user-{ME}.slice"}
        self.addCleanup(setattr, netcover, "_imds_cgroups", real)
        imds.note(imds.PREFIX_OUT, ME, packet(CRED))
        found = [f for f in netcover.sweep(base) if f["kind"] == "imds_access"]
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["item"].startswith("session:"))

    def test_while_learning_it_learns_into_the_baseline_and_says_nothing(self):
        base = self._base(sealed=True, maturing=True)
        imds.note(imds.PREFIX_OUT, ME, packet(CRED))
        self.assertEqual(netcover.sweep(base), [])
        learned = (baseline.load() or {}).get("sets", {}).get("imds_access") or {}
        self.assertEqual(list(learned), [f"uid:{pwd.getpwuid(ME).pw_name}|cred"])

    def test_after_learning_it_reports_and_accept_silences_it(self):
        base = self._base(sealed=True)
        imds.note(imds.PREFIX_OUT, ME, packet(CRED))
        found = [f for f in netcover.sweep(base) if f["kind"] == "imds_access"]
        self.assertEqual(len(found), 1)
        self.assertTrue(baseline.accept("imds_access", found[0]["item"]))
        imds._state.update(told={})
        imds.note(imds.PREFIX_OUT, ME, packet(CRED))
        base = baseline.load()
        self.assertEqual([f for f in netcover.sweep(base) if f["kind"] == "imds_access"], [])

    def test_every_new_set_can_be_accepted(self):
        self._base(sealed=True)
        for key in baseline.COB_RED_SETS:
            self.assertTrue(baseline.accept(key, "x"), key)

    def test_the_guard_runs_it_in_every_sweep(self):
        base = self._base(sealed=True)
        imds.note(imds.PREFIX_OUT, ME, packet(CRED))
        found = guard._coverage_012(base, base.get("sets") or {})
        self.assertTrue(any(f["kind"] == "imds_access" for f in found))
        import inspect
        self.assertIn("_coverage_012(base, sets)", inspect.getsource(guard._detectors_010))


if __name__ == "__main__":
    unittest.main()
