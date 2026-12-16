"""0.1.2 · pista «cuentas» · revisión, bloque 7 (S7, C4, O9): el agente SSH.
Corre con:  python -m unittest discover -s tests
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

from arx import accounts, sshsig  # noqa: E402
from test_0112_cuentas_llaves import TestKey  # noqa: E402

TEXT = "arx-auth-v1 host=h account=mperez perm=maintain action=protect-unlock nonce=ab exp=1"


class TheAgentOnlySignsWithAHardwareKey(unittest.TestCase):
    def flow(self, key, offered=None, sock="/tmp/agente.sock"):
        signed, out = [], io.StringIO()
        lines = key.sign(TEXT).split("\n")

        def agent_sign(path, blob, message, namespace="arx", timeout=60.0):
            signed.append(blob)
            return key.sign(message)
        env = {"SSH_AUTH_SOCK": sock} if sock else {}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(sshsig, "agent_keys", lambda path, timeout=5.0: offered or [key.blob]), \
                mock.patch.object(sshsig, "agent_sign", agent_sign), contextlib.redirect_stdout(out):
            if not sock:
                os.environ.pop("SSH_AUTH_SOCK", None)
            sig = accounts.sign_flow({"keys": [{"blob": key.line.split()[1]}]}, TEXT, lambda p: lines.pop(0) if lines else "")
        return signed, sig, out.getvalue()

    def test_a_software_key_in_the_agent_is_not_asked(self):
        """S7/C4: con `ssh -A` y una llave de software, root firmaba cualquier desafío sin que la persona lo supiera."""
        key = TestKey("software")
        signed, sig, out = self.flow(key)
        self.assertEqual(signed, [])
        self.assertIn("ssh-keygen -Y sign", out)
        self.assertIn("reenviado", out.replace("forwarded", "reenviado").replace("reenvió", "reenviado"))
        self.assertTrue(sshsig.verify(sig, TEXT.encode(), key.line.split()[1])[0])

    def test_a_fido2_key_in_the_agent_signs_with_a_touch(self):
        key = TestKey("fido", hardware=True)
        signed, sig, out = self.flow(key)
        self.assertEqual(signed, [key.blob])
        self.assertNotIn("ssh-keygen -Y sign", out)

    def test_the_key_file_follows_the_key_type(self):
        """O9: «-f ~/.ssh/id_ed25519» no sirve para una llave FIDO2."""
        _s, _sig, out = self.flow(TestKey("fido", hardware=True), offered=[b"otra"])
        self.assertIn("-f ~/.ssh/id_ed25519_sk", out)

    def test_without_an_agent_and_a_fido2_key_it_says_how_to_keep_it_through_sudo(self):
        _s, _sig, out = self.flow(TestKey("fido", hardware=True), sock=None)
        self.assertIn("--preserve-env=SSH_AUTH_SOCK", out)


if __name__ == "__main__":
    unittest.main()
