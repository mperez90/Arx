"""v0.1.0 · fase 5 · W11: reglas YARA en `arx scan` (el programa yara si está; si no, el motor propio).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import sandbox, yara  # noqa: E402

RULES = r'''
// un comentario { con llaves }
rule Webshell_Eval : php webshell {
    meta:
        description = "eval over request data"
        severity = "high"
    strings:
        $eval = "eval(" nocase
        $req = /\$_(POST|GET|REQUEST)\[/
        $b64 = "base64_decode" fullword
    condition:
        $eval and ($req or $b64)
}

/* otra regla */
rule ELF_Miner_Pool {
    strings:
        $elf = { 7F 45 4C 46 }
        $stratum = "stratum+tcp://" ascii wide
        $jump = { 6A 0? [2-4] C3 }
    condition:
        $elf at 0 and uint32(0) == 0x464C457F and (#stratum >= 1 or $jump) and filesize < 10MB
}

rule Two_Of_Three {
    strings:
        $a1 = "alpha"
        $a2 = "beta"
        $x = "gamma"
    condition:
        2 of ($a*, $x)
}
'''


class Engine(unittest.TestCase):
    def setUp(self):
        self.rules = {r.name: r for r in yara.parse(RULES)}

    def test_parse(self):
        self.assertEqual(sorted(self.rules), ["ELF_Miner_Pool", "Two_Of_Three", "Webshell_Eval"])
        self.assertEqual(self.rules["Webshell_Eval"].tags, ["php", "webshell"])
        self.assertEqual(self.rules["Webshell_Eval"].sev, "malicious")        # severity = high → malicioso
        low = yara.parse('rule l { meta: severity = "medium" strings: $a = "x" condition: $a }')[0]
        self.assertEqual(low.sev, "suspicious")

    def test_text_nocase_regex_fullword(self):
        r = self.rules["Webshell_Eval"]
        self.assertTrue(r.matches(b"<?php EVAL($_POST['x']); ?>", 30))
        self.assertTrue(r.matches(b"<?php eval(base64_decode('...')); ?>", 30))
        self.assertFalse(r.matches(b"<?php eval(my_base64_decoder($x)); ?>", 30))    # fullword
        self.assertFalse(r.matches(b"<?php echo $_POST['x']; ?>", 30))

    def test_hex_at_uint_count_wide_filesize(self):
        r = self.rules["ELF_Miner_Pool"]
        elf = b"\x7fELF" + b"\x00" * 60
        self.assertTrue(r.matches(elf + "stratum+tcp://".encode("utf-16-le"), 100))            # wide
        self.assertTrue(r.matches(elf + b"stratum+tcp://pool:3333", 100))
        self.assertTrue(r.matches(elf + b"\x6a\x05\x11\x22\x33\xc3", 100))                      # 0? y [2-4]
        self.assertFalse(r.matches(elf + b"\x6a\x15\x11\x22\x33\xc3", 100))                     # 1? no casa 0?
        self.assertFalse(r.matches(b"XX" + elf + b"stratum+tcp://", 100))                        # $elf at 0
        self.assertFalse(r.matches(elf + b"stratum+tcp://", 20 * 1024 * 1024))                  # filesize

    def test_n_of(self):
        r = self.rules["Two_Of_Three"]
        self.assertTrue(r.matches(b"alpha gamma", 11))
        self.assertTrue(r.matches(b"alpha beta", 10))
        self.assertFalse(r.matches(b"alpha", 5))

    def test_refused_with_reasons(self):
        cases = {
            'import "pe"\nrule a { condition: pe.number_of_sections > 2 }': "import",
            'rule a { strings: $a = "x" condition: for any i in (1..2): ($a at i) }': "for",
            'rule a { strings: $a = "x" xor condition: $a }': "xor",
            'rule a { strings: $a = { 00 [0-99999] 01 } condition: $a }': "demasiado amplio",
            'rule a { strings: $a = "x" condition: $b }': "$b",
            'rule a { strings: $a = "x" }': "condición",
            'rule a { condition: true ': "llaves",
            "just text": "ninguna regla",
        }
        for text, why in cases.items():
            with self.assertRaises(yara.YaraError, msg=text) as cm:
                yara.parse(text)
            self.assertIn(why, str(cm.exception), text)


class InScan(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        (Path(self.tmp) / "r").mkdir()
        (Path(self.tmp) / "r" / "web.yar").write_text(RULES)
        (Path(self.tmp) / "r" / "bad.yar").write_text('import "pe"\nrule x { condition: true }')
        self.shell = Path(self.tmp) / "shell.php"
        self.shell.write_text("<?php @eval($_POST['c']); ?>")
        self.yara_bin = mock.patch.object(yara.runcmd, "tool", lambda name: None)   # el motor propio
        self.yara_bin.start()
        self.addCleanup(self.yara_bin.stop)

    def cli(self, *argv):
        from arx import cli
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = cli.main(list(argv))
        return rc, out.getvalue()

    def test_import_and_scan(self):
        rc, out = self.cli("yara", "import", str(Path(self.tmp) / "r"))
        self.assertEqual(rc, 0, out)
        self.assertIn("3 regla(s)", out)
        self.assertIn("1 rechazados", out)
        rep = sandbox.analyze(str(self.shell), with_yara=True)
        self.assertIn("yara:Webshell_Eval", [h["rule"] for h in rep["hits"]])
        self.assertNotEqual(rep["verdict"], "clean")
        rep = sandbox.analyze(str(self.shell))                     # sin YARA: el guardián no lo usa
        self.assertNotIn("yara:Webshell_Eval", [h["rule"] for h in rep["hits"]])
        rc, out = self.cli("yara", "list")
        self.assertIn("Webshell_Eval", out)
        rc, _ = self.cli("yara", "rm", "web.yar")
        self.assertEqual(rc, 0)
        self.assertEqual(yara.files(), [])

    def test_the_yara_program_is_preferred_when_installed(self):
        """rev-caza-012c (Y1): el del sistema, con el entorno mínimo, sobre los bytes que leyó Arx (copiados a la raíz
        propia del hijo, no la ruta), sin privilegios."""
        yara.import_path(str(Path(self.tmp) / "r" / "web.yar"))
        self.yara_bin.stop()
        calls = []

        class Proc:   # el Popen de yara: su salida, un código 0 y sin terminal
            def __init__(self, argv, **k):
                calls.append((argv, k))
                self.pid = 999999
                r, w = os.pipe()
                os.write(w, b"n0:Webshell_Eval /target\n")
                os.close(w)
                r2, w2 = os.pipe()
                os.close(w2)
                self.stdout, self.stderr = os.fdopen(r, "rb"), os.fdopen(r2, "rb")

            def wait(self):
                return 0

        given = []
        real_plan = yara.root_plan

        def plan(exe, rules, data):
            given.append(data)
            return real_plan(exe, rules, data)
        with mock.patch.object(yara.runcmd, "tool", lambda name: "/usr/bin/yara"), \
                mock.patch.object(yara.os, "setresuid", create=True), \
                mock.patch.object(yara.os, "geteuid", lambda: 0), \
                mock.patch.object(yara.os, "uname", lambda: mock.Mock(machine="x86_64")), \
                mock.patch.object(yara.os, "waitid", lambda *a: object()), \
                mock.patch.object(yara.os, "killpg", lambda pg, s: None), \
                mock.patch.object(yara, "free_uid", lambda: 1900000000), \
                mock.patch.object(yara, "_mountpoint", lambda: "/run/arx/yara-root"), \
                mock.patch.object(yara, "root_plan", plan), \
                mock.patch.object(yara.subprocess, "Popen", Proc):
            got = yara.hits(b"<?php eval($_POST[x]);", 22, str(self.shell))
        self.yara_bin.start()
        self.assertEqual([h["rule"] for h in got], ["yara:Webshell_Eval"])
        argv, k = calls[0]
        self.assertEqual(argv[0], "/usr/bin/yara")                    # el del sistema, por su ruta
        self.assertNotIn(str(self.shell), argv)                       # nunca la ruta del fichero
        self.assertEqual(k["env"]["PATH"], yara.runcmd.SYSTEM_PATH)
        self.assertTrue(callable(k["preexec_fn"]))                    # sin privilegios
        self.assertIs(k["stdin"], yara.subprocess.DEVNULL)            # B1: sin la terminal
        self.assertTrue(k["start_new_session"])
        self.assertEqual(given[-1], b"<?php eval($_POST[x]);")         # lo que juzga es lo que leyó Arx
        self.assertEqual(argv[-1], "/target")                          # en la raíz propia del hijo


if __name__ == "__main__":
    unittest.main()
