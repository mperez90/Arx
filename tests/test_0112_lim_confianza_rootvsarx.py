"""0.1.2 · lim-confianza, L3-6: lo que root podía hacer contra Arx con el gate en marcha, y lo que no se puede impedir.

  · `inode_mkdir` bajo los cgroups de Arx: el núcleo lo niega a quien no es Arx (mkdir_program; probado en Debian 13,
    6.12, con el LSM bpf: el mkdir de root da EPERM, el de Arx pasa, fuera de Arx nada cambia, y al cerrar queda abierto);
  · los equipos de `arx remote` bajo el gate: un cambio en remote.json que nadie con cuenta anunció no da operación ni
    lo sensible por ese canal (solo lectura) y se avisa en crítico; quitar o desconfiar de un equipo solo endurece;
  · sin gate y con el disco lleno, la CLI apunta el uso de un código en /run (tmpfs) y el administrador puede autenticar,
    sin que un código valga dos veces.
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config, totp  # noqa: E402
from arx.modules import bpflsm, remote, selfprotect  # noqa: E402


class KernelMkdir(unittest.TestCase):
    OFF = {"i_sb": 40, "s_magic": 96, "i_ino": 64, "f_mode": 20, "f_inode": 32, "tgid": 2000}

    def test_the_program_assembles_like_its_siblings(self):
        prog = bpflsm.mkdir_program(self.OFF, 3, 4, 5, 6)
        self.assertEqual(len(prog) % 8, 0)
        self.assertGreater(len(prog) // 8, 20)
        self.assertEqual(bpflsm.MKDIR_HOOK, "bpf_lsm_inode_mkdir")

    def test_the_unit_directories_are_registered_with_their_role(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for unit in ("arx.service", "arx-gate.service"):
            os.makedirs(os.path.join(d, unit, "sub"))
            open(os.path.join(d, unit, "cgroup.kill"), "w").close()
        got = selfprotect._arx_cgfiles(d)
        self.assertEqual(got[os.stat(os.path.join(d, "arx.service")).st_ino], bpflsm.ROLE_GUARD)
        self.assertEqual(got[os.stat(os.path.join(d, "arx-gate.service", "sub")).st_ino], bpflsm.ROLE_GATE)


class RemoteDevicesUnderTheGate(unittest.TestCase):
    PREV = {"devices": {"a1": {"fp": "SHA256:x", "type": "ssh-ed25519", "blob": "k1", "trusted": True,
                               "disabled": False, "breakglass": False, "account": "ana"},
                        "b2": {"fp": "SHA256:y", "type": "ssh-ed25519", "blob": "k2", "trusted": False,
                               "disabled": False, "breakglass": False, "account": "ana"}}}

    def cur(self, **change):
        import copy
        c = copy.deepcopy(self.PREV)
        for did, fields in change.items():
            if fields is None:
                c["devices"].pop(did)
            else:
                c["devices"].setdefault(did, {}).update(fields)
        return c

    def test_what_only_hardens_is_adopted(self):
        self.assertTrue(selfprotect._remote_hardens(self.PREV, self.cur(b2=None)))            # quitar
        self.assertTrue(selfprotect._remote_hardens(self.PREV, self.cur(a1={"trusted": False})))   # desconfiar
        self.assertTrue(selfprotect._remote_hardens(self.PREV, self.cur(a1={"disabled": True})))

    def test_what_loosens_needs_an_account(self):
        self.assertFalse(selfprotect._remote_hardens(self.PREV, self.cur(b2={"trusted": True})))
        self.assertFalse(selfprotect._remote_hardens(self.PREV, self.cur(c3={"fp": "SHA256:z", "type": "ssh-ed25519", "blob": "k3"})))
        self.assertFalse(selfprotect._remote_hardens(self.PREV, self.cur(a1={"blob": "other"})))
        self.assertFalse(selfprotect._remote_hardens(self.PREV, self.cur(a1={"type": "ssh-rsa"})))
        self.assertFalse(selfprotect._remote_hardens(self.PREV, self.cur(a1={"breakglass": True})))
        self.assertFalse(selfprotect._remote_hardens(self.PREV, self.cur(b2={"account": "root"})))

    def test_the_channel_only_reads_while_the_list_is_not_attested(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        recs = []
        dev = {"name": "portátil", "account": "ana", "trusted": True}
        acct = {"accounts": {"ana": {"status": "active", "perms": ["read", "operate", "decide", "configure"]}}}
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d}), \
                mock.patch.object(accounts, "exist", lambda: True), \
                mock.patch.object(accounts, "load", lambda: acct), \
                mock.patch.object(accounts, "perms_of", lambda a: set(a["perms"]) | {"read"}), \
                mock.patch.object(accounts, "attested", lambda key, now=None: False), \
                mock.patch.object(remote, "_record", lambda kind, sev, detail, **e: recs.append((kind, sev))), \
                mock.patch("builtins.print"):
            level, name = remote.classify(["status"])
            self.assertEqual(level, remote.READ)
            for argv in (["status"],):
                remote.handle(argv, dev, "a1", "10.0.0.5", {}, None, [], None)
            self.assertNotIn(("remote_unattested", "crit"), recs)
            self.assertEqual(remote.classify(["protect", "on"])[0], remote.OPERATE)
            remote.handle(["protect", "on"], dev, "a1", "10.0.0.5", {}, "123456", [], None)
            self.assertIn(("remote_unattested", "crit"), recs)


class DiskFullWithoutTheGate(unittest.TestCase):
    """La CLI sin gate y con el disco lleno: el uso del código se apunta en /run (otro sistema de ficheros)."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c"), ("ARX_RUN_DIR", "run")):
            os.makedirs(os.path.join(d, sub))
            p = mock.patch.dict(os.environ, {k: os.path.join(d, sub)})
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(setattr, accounts, "SCRYPT_N", accounts.SCRYPT_N)
        accounts.SCRYPT_N = 2 ** 10
        accounts._forget_gate()
        self.addCleanup(accounts._forget_gate)
        saved = {k: dict(v) for k, v in accounts._MEM.items()}
        self.addCleanup(lambda: (accounts._MEM.clear(), accounts._MEM.update(saved)))
        accounts._MEM.update(counters={}, fails={}, nonces={})
        for p in (mock.patch.object(accounts, "_record", lambda *a, **k: None),
                  mock.patch.object(accounts, "_notify", lambda text: None)):
            p.start()
            self.addCleanup(p.stop)
        ok, why, self.secret, _ = accounts.init_superadmin("mperez", "M", "una clave larga de prueba 123")
        self.assertTrue(ok, why)
        self.t0 = 1_797_000_000

    def full_disk_for_accounts(self):
        """Solo /etc/arx (accounts.json) no cabe: /run (tmpfs) sí."""
        real = config.write_json
        acc = str(accounts._path())

        def write(path, data, *a, **k):
            if str(path) == acc:
                raise OSError(28, "No space left on device")
            return real(path, data, *a, **k)
        return mock.patch.object(config, "write_json", write)

    def code(self, t):
        import base64
        return totp._code(base64.b32decode(self.secret), int(t // totp.STEP_S))

    def test_the_admin_can_authenticate_and_a_code_still_counts_once(self):
        code = self.code(self.t0)
        with self.full_disk_for_accounts():
            self.assertIsNone(accounts.check_code("mperez", code, self.t0))
            accounts._MEM["counters"].clear()                   # otro proceso: sin la memoria de este
            self.assertIsNotNone(accounts.check_code("mperez", code, self.t0 + 1))


if __name__ == "__main__":
    unittest.main()
