"""rc10 · B90 (CPU del señuelo): el ajuste de la lista blanca de flood va en una sola transacción de nft y no obliga a
preguntar otra vez por cada bloqueo.  Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import subprocess  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402


class OwnTransaction(unittest.TestCase):
    def test_one_process_one_generation_verification_kept(self):
        calls, gens = [], iter([41, 42])
        def run(argv, **kw):
            calls.append((argv, kw.get("input")))
            return subprocess.CompletedProcess(argv, 0, "", "")
        response._kernel_verified.update(gen=41, sig="s", at=0.0)
        with mock.patch.object(response.subprocess, "run", side_effect=run), \
                mock.patch.object(response, "_ruleset_generation", side_effect=lambda: next(gens)):
            ok = response._run_nft_cmds([["nft", "flush", "set", "inet", "arx", "flood_ok4"],
                                         ["nft", "add", "element", "inet", "arx", "flood_ok4", "{", "10.0.0.0/8", "}"]],
                                        own=True)
        self.assertTrue(ok)
        self.assertEqual([c[0] for c in calls], [["nft", "-f", "-"]])
        self.assertEqual(calls[0][1], "flush set inet arx flood_ok4\nadd element inet arx flood_ok4 { 10.0.0.0/8 }\n")
        self.assertEqual(response._kernel_verified["gen"], 42)        # la nuestra: sigue todo en su sitio

    def test_a_failed_transaction_changes_nothing_and_says_so(self):
        response._kernel_verified.update(gen=7, sig="s", at=0.0)
        with mock.patch.object(response.subprocess, "run",
                               return_value=subprocess.CompletedProcess([], 1, "", "Error")), \
                mock.patch.object(response, "_ruleset_generation", return_value=7):
            self.assertFalse(response._run_nft_cmds([["nft", "add", "set", "inet", "arx", "x"]], own=True))
        self.assertEqual(response._kernel_verified["gen"], 7)

    def test_flood_uses_it(self):
        from arx.modules import flood
        seen = []
        with mock.patch.object(response, "_run_nft_cmds", side_effect=lambda c, own=False: seen.append(own) or True):
            flood._state["allow_sig"] = None
            st = flood.settings({})
            flood.ensure(True, st, (), listing="table inet arx {\n}\n")
        self.assertEqual(seen, [True])



class AdminAccountsCache(unittest.TestCase):
    def test_asked_once_while_passwd_group_and_sudoers_do_not_change(self):
        response._admin_cache.clear()
        self.addCleanup(response._admin_cache.clear)
        calls, sig = [], ["a"]
        with mock.patch.object(response, "_admin_accounts_now", side_effect=lambda: calls.append(1) or {"root"}), \
                mock.patch.object(response, "_admin_signature", side_effect=lambda: tuple(sig)):
            self.assertEqual(response._admin_accounts(), {"root"})
            self.assertEqual(response._admin_accounts(), {"root"})
            self.assertEqual(len(calls), 1)
            sig[0] = "b"                                               # alguien tocó sudoers: se vuelve a mirar
            response._admin_accounts()
            self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main()
