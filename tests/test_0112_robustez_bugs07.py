"""0.1.2 · robustez · bugs del núcleo del anexo 07: #2 (caché de licencia), #3 (el asistente pierde secretos),
#6 (--json con códigos ANSI), #9 (--word-stdin lee la clave), #10 (registros rotados; systemctl sin plazo).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import gzip  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

SRC = os.path.join(os.path.dirname(__file__), "..", "src")
sys.path.insert(0, SRC)

from arx import config  # noqa: E402
from arx import license as lic  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.d = d
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")


class License(Base):
    def _cache(self, signed: bool) -> None:
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        cache = {"status": "granted", "tier": "business", "last_validated_at": now}
        if signed:
            cache["sig"] = lic._sign(cache)
        lic.save({"key": "ARX-TEST", "cache": cache})

    def test_2_a_cache_without_signature_is_not_trusted(self):
        """Antes: `if cache.get("sig") and not _verify(cache)`: sin `sig`, la caché valía tal cual (Business gratis)."""
        self._cache(signed=False)
        tier, why = lic.effective_tier()
        self.assertEqual(tier, "core")
        self.assertIn("sin firma", why)

    def test_2_a_signed_cache_still_works(self):
        self._cache(signed=True)
        self.assertEqual(lic.effective_tier()[0], "business")


class SetupSecrets(Base):
    def test_3_what_the_wizard_did_not_touch_survives(self):
        """Antes: el asistente guardaba al final los secretos que cargó al principio y borraba `license_cache_hmac`,
        creada entre medias al activar la licencia: la caché pasaba por manipulada y Pro/Business quedaban negados."""
        from arx.modules import setup
        config.save_secrets({"anthropic": "sk-a"})
        start = config.load_secrets()
        store = dict(start)
        lic._hmac_key()                                        # activar la licencia la crea en disco
        self._signed = lic._sign({"x": 1})
        store["telegram_bot_token"] = "123:abc"                # lo que sí cambió el asistente
        config.save_secrets(setup._merge_secrets(config.load_secrets(), start, store))
        got = config.load_secrets()
        self.assertIn("license_cache_hmac", got)
        self.assertEqual(got["telegram_bot_token"], "123:abc")
        self.assertEqual(got["anthropic"], "sk-a")
        self.assertEqual(lic._sign({"x": 1}), self._signed)     # la misma llave: la caché sigue siendo válida

    def test_3_what_the_wizard_removed_stays_removed(self):
        from arx.modules import setup
        before = {"a": 1, "b": 2}
        wizard = {"a": 1}
        self.assertEqual(setup._merge_secrets({"a": 1, "b": 2, "c": 3}, before, wizard), {"a": 1, "c": 3})


class JsonWithoutColor(Base):
    def test_6_json_output_never_goes_through_the_painter(self):
        """Antes: con stdout en una terminal o ARX_COLOR=always, los códigos ANSI entraban dentro de las cadenas JSON."""
        env = {**os.environ, "ARX_COLOR": "always", "PYTHONPATH": SRC, "ARX_LANG": "en"}
        code = "import sys; from arx.cli import entry; sys.argv = ['arx', 'doctor', '--json']; entry()"
        r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=120)
        self.assertNotIn("\x1b[", r.stdout)
        json.loads(r.stdout)
        from arx import cli
        p = cli.build_parser()
        self.assertTrue(cli._machine_output(p.parse_args(["metrics", "--json"]), ["metrics", "--json"]))
        self.assertTrue(cli._machine_output(p.parse_args(["forensics", "--indicators"]), ["forensics",
                                                                                          "--indicators"]))
        self.assertFalse(cli._machine_output(p.parse_args(["status"]), ["status"]))


class KeyStdin(Base):
    def test_9_the_option_says_what_it_reads_and_the_old_name_still_works(self):
        from arx import cli
        p = cli.build_parser()
        self.assertTrue(p.parse_args(["setup", "--answers", "a.json", "--key-stdin"]).key_stdin)
        self.assertTrue(p.parse_args(["setup", "--answers", "a.json", "--word-stdin"]).key_stdin)
        sub = next(a for a in p._actions if a.dest == "cmd").choices["setup"]
        text = sub.format_help()
        self.assertIn("--key-stdin", text)
        self.assertNotIn("--word-stdin", text)
        self.assertIn("admin_key", text)


class CopyTruncate(Base):
    def setUp(self):
        super().setUp()
        from arx.modules import sensors
        self.sensors = sensors
        self.log = os.path.join(self.d, "auth.log")
        with open(self.log, "w") as f:
            f.write("".join(f"Dec 13 10:00:{i:02d} host sshd[1]: line {i}\n" for i in range(40)))
        sensors._tail_new(self.log, "authlog")                    # arranca al final
        with open(self.log, "a") as f:
            f.write("Dec 13 10:01:00 host sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2\n")
        self.assertEqual(len(sensors._tail_new(self.log, "authlog")[0]), 1)

    def _truncate(self):
        with open(self.log, "r+") as f:
            f.truncate(0)

    def test_10_logrotate_copytruncate_is_not_tampering(self):
        """Antes: `copytruncate` (copia a auth.log.1 y vacía en su sitio, mismo inodo) salía como log_tamper alto en cada
        rotación."""
        shutil.copy(self.log, self.log + ".1")
        self._truncate()
        with open(self.log, "a") as f:
            f.write("Dec 14 00:00:01 host sshd[2]: after rotation\n")
        lines, tampered = self.sensors._tail_new(self.log, "authlog")
        self.assertFalse(tampered)
        self.assertEqual(lines, ["Dec 14 00:00:01 host sshd[2]: after rotation"])   # lo nuevo, desde el principio

    def test_10_a_compressed_or_dated_copy_counts_too(self):
        with open(self.log, "rb") as src, gzip.open(self.log + "-20261214.gz", "wb") as dst:
            dst.write(src.read())
        self._truncate()
        self.assertFalse(self.sensors._tail_new(self.log, "authlog")[1])

    def test_10_emptying_it_without_a_copy_is_still_tampering(self):
        self._truncate()
        self.assertTrue(self.sensors._tail_new(self.log, "authlog")[1])

    def test_10_a_copy_with_other_content_does_not_excuse_it(self):
        with open(self.log + ".1", "w") as f:
            f.write("x" * os.path.getsize(self.log))
        self._truncate()
        self.assertTrue(self.sensors._tail_new(self.log, "authlog")[1])


class SystemctlTimeouts(unittest.TestCase):
    def test_10_every_systemctl_call_has_a_deadline(self):
        """Antes: `subprocess.run(["systemctl", …])` sin plazo en cli.py y service.py: un systemd atascado colgaba la
        orden para siempre."""
        for path in (os.path.join(SRC, "arx", "cli.py"), os.path.join(SRC, "arx", "modules", "service.py")):
            tree = ast.parse(open(path, encoding="utf-8").read())
            for node in ast.walk(tree):
                if not (isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "run" and node.args):
                    continue
                first = node.args[0]
                if isinstance(first, ast.List) and first.elts and isinstance(first.elts[0], ast.Constant) \
                        and first.elts[0].value == "systemctl":
                    self.assertIn("timeout", {k.arg for k in node.keywords}, f"{path}:{node.lineno}")

    def test_10_a_hung_systemctl_is_a_failure_not_a_hang(self):
        from arx.modules import service
        with mock.patch.object(service.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(["systemctl", "daemon-reload"], 60)) as run:
            r = service.systemctl("daemon-reload", check=False)
        self.assertEqual(r.returncode, 124)
        self.assertEqual(run.call_args.kwargs["timeout"], service.SYSTEMCTL_TIMEOUT_S["daemon-reload"])
        with mock.patch.object(service.subprocess, "run",
                               side_effect=subprocess.TimeoutExpired(["systemctl", "is-active"], 10)):
            self.assertEqual(service.systemctl("is-active", "arx", capture_output=True, text=True).stdout, "")


if __name__ == "__main__":
    unittest.main()
