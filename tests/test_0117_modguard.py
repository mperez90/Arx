"""rc10 · el guardián de módulos: solo módulos firmados (sig_enforce en caliente), ningún código en el kernel desde una
sesión sin tu palabra (BPF-LSM en kernel_read_file y kernel_load_data) y nadie fuera de Arx pide sus programas por id.
Lo del núcleo se probó en Debian 13 y Rocky 9 (y Docker con «solo firmados»); aquí, la lógica.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import lzma  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import modguard, selfprotect  # noqa: E402

OFF = {"hooks": {"read": 1, "load": 2, "bpf": 3}, "arg": {"read": 1, "load": 0, "bpf": 0, "attr": 1}}


class Programs(unittest.TestCase):
    def test_they_assemble(self):
        for hook in ("read", "load"):
            code = modguard.load_program(hook, OFF, 3, 4)
            self.assertEqual(len(code) % 8, 0)
            self.assertGreater(len(code), 40 * 8)
        self.assertEqual(len(modguard.bpf_program(OFF, 5, 6, 7)) % 8, 0)


class MapDelete(unittest.TestCase):
    def test_a_delete_leaves_everything_after_the_key_at_zero(self):
        """CHECK_ATTR: con el puntero de valor puesto, el núcleo devolvía EINVAL y nunca se borraba nada."""
        from arx.modules import bpflsm
        seen = {}
        with mock.patch.object(bpflsm, "_sys", side_effect=lambda cmd, attr: seen.update(cmd=cmd, attr=attr) or 0):
            bpflsm.map_delete(5, b"\x07\x00\x00\x00")
        self.assertEqual(seen["cmd"], bpflsm.BPF_MAP_DELETE_ELEM)
        self.assertEqual(seen["attr"][16:], b"\0" * (len(seen["attr"]) - 16))
        with mock.patch.object(bpflsm, "_sys", side_effect=lambda cmd, attr: seen.update(attr=attr) or 0):
            bpflsm.map_update(5, b"\x07\x00\x00\x00", b"\x01" * 8)
        self.assertNotEqual(seen["attr"][16:24], b"\0" * 8)          # una actualización sí lleva el valor


class Signed(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        self.param = self.d / "sig_enforce"
        self.param.write_text("N\n")

    def test_auto_switches_on_when_nothing_needs_unsigned(self):
        st = modguard.apply_signed({}, str(self.param), check=lambda: [])
        self.assertEqual(st["state"], "on")
        self.assertTrue(st["changed"])
        self.assertEqual(self.param.read_text(), "1")

    def test_auto_does_not_when_something_would_break(self):
        st = modguard.apply_signed({}, str(self.param), check=lambda: ["zfs.ko sin firma"])
        self.assertEqual(st["state"], "off")
        self.assertIn("zfs", st["why"])
        self.assertEqual(self.param.read_text(), "N\n")
        self.assertEqual(modguard.signed_findings({}, st)[0]["sev"], "low")

    def test_on_forces_and_off_leaves(self):
        self.assertEqual(modguard.apply_signed({"modules": {"signed_only": "off"}}, str(self.param))["state"], "off")
        st = modguard.apply_signed({"modules": {"signed_only": "on"}}, str(self.param), check=lambda: ["x"])
        self.assertEqual(st["state"], "on")

    def test_unavailable_kernel(self):
        self.assertEqual(modguard.apply_signed({}, str(self.d / "nope"))["state"], "unavailable")

    def test_signature_trailer(self):
        signed = self.d / "a.ko"
        signed.write_bytes(b"\x7fELF" + b"\0" * 100 + modguard.SIG_MAGIC)
        plain = self.d / "b.ko"
        plain.write_bytes(b"\x7fELF" + b"\0" * 100)
        xz = self.d / "c.ko.xz"
        xz.write_bytes(lzma.compress(b"\x7fELF" + b"\0" * 100 + modguard.SIG_MAGIC))
        self.assertTrue(modguard._signed(str(signed)))
        self.assertFalse(modguard._signed(str(plain)))
        self.assertTrue(modguard._signed(str(xz)))

    def test_blockers(self):
        root = self.d / "root"
        (root / "sys/module/zfs").mkdir(parents=True)
        (root / "sys/module/zfs/taint").write_text("OE\n")
        (root / "sys/module/ext4").mkdir(parents=True)
        (root / "sys/module/ext4/taint").write_text("\n")
        upd = root / "lib/modules/6.1.0/updates/dkms"
        upd.mkdir(parents=True)
        (upd / "evil.ko").write_bytes(b"\x7fELF" + b"\0" * 64)
        with mock.patch.object(modguard, "_signer", return_value=None):
            got = modguard.blockers("6.1.0", str(root))
        self.assertTrue(any("zfs" in g for g in got))
        self.assertTrue(any("evil.ko" in g for g in got))
        self.assertFalse(any("ext4" in g for g in got))


class Findings(unittest.TestCase):
    def ev(self, **kw):
        return {"action": "kernel_code", "pid": 42, "uid": 0, "comm": "insmod", "kind": "module", **kw}

    def test_each_decision(self):
        got = {f["kind"] + ":" + f["sev"] for f in modguard.findings(
            [self.ev(decision="denied"), self.ev(decision="observed", comm="modprobe"),
             self.ev(decision="window", comm="m2"), self.ev(decision="allowed", comm="dockerd"),
             self.ev(kind="arx_bpf", decision="denied", comm=None)])}
        self.assertEqual(got, {"kernel_code_denied:crit", "kernel_code_load:high", "kernel_code_load:info",
                               "self_tamper:crit"})

    def test_kernel_says_it_rejected_one(self):
        got = modguard.kernel_rejections(["foo", "Loading of unsigned module is rejected",
                                          "Loading of module with unavailable key is rejected"])
        self.assertEqual(len(got), 2)
        self.assertEqual(got[0]["sev"], "crit")


class Story(unittest.TestCase):
    def test_a_refused_load_adds_to_the_session_owners_story(self):
        from arx.modules import intrusion
        f = modguard.findings([{"action": "kernel_code", "pid": 7, "uid": 0, "comm": "insmod", "kind": "module",
                                "decision": "denied", "user": "ana"}])[0]
        self.assertEqual(intrusion.actor_of(f)[0], "ana")
        self.assertEqual(intrusion.signal_of(f), (intrusion.EVASION, 4))

    def test_session_uid_from_the_slice(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        (d / "user.slice" / "user-1001.slice").mkdir(parents=True)
        ino = os.stat(d / "user.slice" / "user-1001.slice").st_ino
        self.assertEqual(modguard.session_uid(ino, str(d)), 1001)
        self.assertIsNone(modguard.session_uid(0, str(d)))


class Loosening(unittest.TestCase):
    def test_editing_the_configuration_does_not_open_the_kernel(self):
        k = selfprotect.Keeper({"modules": {"guard": "enforce"}})
        with mock.patch("arx.modules.bpflsm.available", return_value=(False, "no bpf")):
            k._sync_modules()
            k.cfg = {"modules": {"guard": "off"}}
            k._sync_modules()
            self.assertEqual(k.mg_mode, "enforce")
            self.assertEqual([e["action"] for e in k.events], ["self_modules_config_refused"])
            k.mod_unlocked_until = time.time() + 60                 # con la ventana de tu palabra, sí
            k._sync_modules()
            self.assertEqual(k.mg_mode, "off")
        f = selfprotect.findings([{"action": "self_modules_config_refused", "want": "off", "at": 1}])
        self.assertEqual(f[0]["sev"], "high")


if __name__ == "__main__":
    unittest.main()
