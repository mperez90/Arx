"""Arx 0.1.2: the secrets a person types or Arx hands to another program go by standard input, never on a command line
or in an argument of a child (another user of the server reads /proc/<pid>/cmdline, and auditd keeps it); the relay of
an update and the gate keep their memory out of swap and without core dumps before they open any secret; and a pass is
of the process that got it (its pid and its start).

Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import io  # noqa: E402
import re  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from arx import accounts_cli, cli, runcmd  # noqa: E402
from arx.modules import gate, gaterelay, maintenance, selfprotect, vitals, witness_cli  # noqa: E402

SRC = HERE.parent / "src" / "arx"
PACKAGING = HERE.parent / "packaging"
SECRET_WORDS = re.compile(r"secret|token|passw|passphrase|api_?key|bearer|otp|seed|words?\b|totp|\buri\b|\bcode\b|"
                          r"credential|recovery", re.I)
# the options whose name says key/pin/code but whose value is not a secret, with what they are
NOT_SECRET_OPTIONS = {
    ("accounts_cli.py", "--key"): "the public key line of an account",
    ("remote.py", "--key"): "the public key line of a device",
    ("export/cli.py", "--key"): "the path of the client key file",
    ("export/cli.py", "--pin"): "the sha256 of the server certificate",
    ("export/cli.py", "--proxy"): "a proxy URL without user and password: one with them is refused, it goes by "
                                  "--proxy-stdin",
    ("witness_cli.py", "--pin"): "the sha256 of the witness certificate",
    ("witness_cli.py", "--key"): "the witness's own public key",
    ("config_cli.py", "key"): "the name of a setting",
}
OPTION_WORDS = re.compile(r"(?:^|[-_])(code|codes|token|secret|password|passwd|pass|passphrase|word|words|seed|key|"
                          r"apikey|otp|totp|pin|cred|credentials|recovery|proxy)(?:$|[-_])", re.I)
FLAG_ACTIONS = {"store_true", "store_false", "count", "store_const", "append_const", "help", "version"}
RUNNERS = {"run", "Popen", "check_output", "check_call", "call", "execv", "execve", "execvp", "execvpe", "spawnv"}


def _sources():
    for base in (SRC, PACKAGING):
        for p in sorted(base.rglob("*.py")):
            with open(p, encoding="utf-8", newline="\n") as f:
                yield base, p, ast.parse(f.read())


class NoSecretOnACommandLine(unittest.TestCase):
    def test_what_arx_runs_carries_no_secret_in_its_arguments_or_environment(self):
        found = []
        for base, p, tree in _sources():
            for n in ast.walk(tree):
                if not isinstance(n, ast.Call) or not n.args:
                    continue
                f = n.func
                name = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
                if name not in RUNNERS:
                    continue
                argv = n.args[0]
                parts = list(argv.elts) if isinstance(argv, (ast.List, ast.Tuple)) else []
                for e in parts:
                    if not isinstance(e, ast.Constant) and SECRET_WORDS.search(ast.unparse(e)):
                        found.append(f"{p.relative_to(base)}:{n.lineno}: {ast.unparse(e)[:60]}")
                for kw in n.keywords:
                    if kw.arg == "env" and SECRET_WORDS.search(ast.unparse(kw.value)):
                        found.append(f"{p.relative_to(base)}:{n.lineno}: env={ast.unparse(kw.value)[:60]}")
        self.assertEqual(found, [])

    def test_what_goes_into_a_unit_environment_is_not_a_secret(self):
        """--setenv of systemd-run, Environment= (a unit or -p) and EnvironmentFile=: the environment of a unit is
        readable through systemd by any user, and systemd-run's argv by anyone. Only what is listed here, and why."""
        listed = {
            ("modules/maintenance.py", "--setenv={key}={value}"): "only _ENV_KEYS and LC_* (the maintenance test)",
            ("modules/unitcheck.py", "Environment="): "the text of a finding: names of variables, never their values",
            ("modules/witness_server.py", "Environment=ARX_CONFIG_DIR=%d"): "a directory (LoadCredential)",
            ("modules/witness_server.py", "Environment=ARX_WITNESS_DIR={STATE} ARX_STATE_DIR={STATE}/state"):
                "two directories",
            ("modules/service.py", "Environment=https_proxy={u} http_proxy={u} no_proxy=localhost,127.0.0.1,::1"):
                "the proxy of network.proxy: a URL checked before, without user and password (refused)",
            ("modules/unitcheck.py", "Environment="): "the start of a notice that names the variables of a drop-in",
        }
        pat = re.compile(r"(?<![A-Za-z])Environment(?:File)?=[^\n]*|--setenv=[^\n'\"]*")
        found = []
        for base, p, tree in _sources():
            rel = str(p.relative_to(base))
            parts = {id(v) for n in ast.walk(tree) if isinstance(n, ast.JoinedStr) for v in n.values}
            for n in ast.walk(tree):
                if id(n) in parts:
                    continue                    # un trozo de un f-string: se mira con él entero
                if isinstance(n, ast.JoinedStr):
                    text = "".join(v.value if isinstance(v, ast.Constant) else "{" + ast.unparse(v.value) + "}"
                                   for v in n.values)
                elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                    text = n.value
                else:
                    continue
                for m in pat.finditer(text):
                    hit = m.group(0).strip()
                    if (rel, hit) not in listed:
                        found.append(f"{rel}:{n.lineno}: {hit[:80]}")
        for p in sorted(PACKAGING.rglob("*")):
            if p.is_file() and p.suffix in ("", ".sh", ".service", ".conf", ".timer", ".spec"):
                with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                    for i, line in enumerate(f, 1):
                        for m in pat.finditer(line):
                            found.append(f"packaging/{p.relative_to(PACKAGING)}:{i}: {m.group(0).strip()[:80]}")
        self.assertEqual(sorted(set(found)), [])

    def test_no_option_takes_a_secret_as_its_value(self):
        found = []
        for base, p, tree in _sources():
            rel = str(p.relative_to(base))
            for n in ast.walk(tree):
                if not (isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "add_argument"):
                    continue
                kws = {k.arg: k.value for k in n.keywords}
                if getattr(kws.get("action"), "value", None) in FLAG_ACTIONS:
                    continue
                names = [a.value for a in n.args if isinstance(a, ast.Constant) and isinstance(a.value, str)]
                dest = getattr(kws.get("dest"), "value", None)
                for opt in names + ([dest] if isinstance(dest, str) else []):
                    if opt.endswith(("-stdin", "_stdin", "-file", "_file")) or not OPTION_WORDS.search(opt.lstrip("-")):
                        continue
                    if (rel, opt) not in NOT_SECRET_OPTIONS and (os.path.basename(rel), opt) not in NOT_SECRET_OPTIONS:
                        found.append(f"{rel}:{n.lineno}: {opt}")
        self.assertEqual(found, [])

    def test_the_enrollment_link_goes_to_qrencode_by_standard_input(self):
        ran = []
        secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
        with mock.patch.object(runcmd, "tool", lambda name: "/usr/bin/qrencode"), \
                mock.patch.object(sys.stdout, "isatty", lambda: True), \
                mock.patch.object(accounts_cli.runcmd, "run", lambda argv, **kw: ran.append((argv, kw))), \
                mock.patch("builtins.print"):
            accounts_cli.show_totp("ana", secret)
        self.assertEqual(len(ran), 1)
        argv, kw = ran[0]
        self.assertFalse([a for a in argv if secret in str(a)], argv)
        self.assertIn(secret.encode(), kw.get("input") or b"")

    def test_the_maintenance_scope_does_not_put_the_proxy_on_its_command_line(self):
        env = {"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive",
               "http_proxy": "http://ana:s3cr3t-pr0xy@proxy.example:3128", "NEEDRESTART_MODE": "a"}
        with mock.patch.object(runcmd, "tool", lambda name: "/usr/bin/" + name), \
                mock.patch("arx.config.disk_resting", lambda: False):
            launch, _scope = maintenance._scope_launch(["/usr/bin/apt-get", "update"], "/", env)
        self.assertFalse([a for a in launch if "s3cr3t" in a], launch)
        self.assertIn("--setenv=LC_ALL=C", launch)
        self.assertIn(f"--setenv=PATH={runcmd.SYSTEM_PATH}", launch)
        got = {}

        class _P:
            pid = 1

            def __init__(self, argv, env=None, **kw):
                got.update(argv=argv, env=env)
        with mock.patch.object(maintenance, "_in_arx_service", lambda: True), \
                mock.patch.object(maintenance, "_is_heavy", lambda argv: True), \
                mock.patch.object(runcmd, "tool", lambda name: "/usr/bin/" + name), \
                mock.patch("arx.config.disk_resting", lambda: False), \
                mock.patch.object(maintenance, "_slot", lambda argv: __import__("threading").Lock()), \
                mock.patch.object(maintenance.subprocess, "Popen", _P):   # (la ranura de verdad no se queda tomada)
            try:
                maintenance.Popen(["/usr/bin/apt-get", "update"], env=env)
            except Exception:  # noqa: BLE001 - lo que pase después de lanzar no es de esta prueba
                pass
        self.assertTrue(got.get("argv"))
        self.assertFalse([a for a in got["argv"] if "s3cr3t" in a])
        self.assertEqual((got.get("env") or {}).get("http_proxy"), env["http_proxy"])   # lo hereda el scope

    def test_the_pairing_code_the_token_and_the_license_key_are_not_arguments(self):
        p = cli.build_parser()
        for argv in (["witness", "add", "https://w:8445", "--pin", "ab" * 32, "--code", "123456"],
                     ["fleet", "enroll", "--console", "https://c", "--token", "t0k3n"],
                     ["license", "activate", "K3Y-1234"]):
            with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
                p.parse_args(argv)
        args = p.parse_args(["witness", "add", "https://w:8445", "--pin", "ab" * 32, "--code-stdin"])
        got = []
        with mock.patch("arx.modules.witness.pair", lambda url, pin, code, name, **kw: got.append(code) or {"ok": False}), \
                mock.patch.object(witness_cli, "_word", lambda *a, **kw: True), \
                mock.patch("sys.stdin", io.StringIO("123456\n")), mock.patch("builtins.print"):
            witness_cli.run(args)
        self.assertEqual(got, ["123456"])
        self.assertTrue(p.parse_args(["fleet", "enroll", "--console", "https://c", "--token-stdin"]).token_stdin)
        self.assertTrue(p.parse_args(["license", "activate", "--key-stdin"]).key_stdin)


    def test_from_standard_input_also_at_a_terminal(self):
        from arx import config

        class _Tty(io.StringIO):
            def isatty(self):
                return True
        with mock.patch("sys.stdin", _Tty("t0k3n\n")), \
                mock.patch.object(config, "read_masked", lambda prompt: "lo escrito en la terminal"):
            self.assertEqual(config.read_secret("? ", from_stdin=True), "t0k3n")
            self.assertEqual(config.read_secret("? "), "lo escrito en la terminal")


class MemoryBeforeSecrets(unittest.TestCase):
    def setUp(self):
        gate._memory_said.clear()
        self.addCleanup(gate._memory_said.clear)
        vitals.reset()
        self.addCleanup(vitals.reset)

    def test_the_gate_locks_its_memory_before_it_opens_the_data_key(self):
        order = []
        with mock.patch.object(selfprotect, "lock_memory", lambda: order.append("lock") or True), \
                mock.patch.object(gate, "_no_core_dumps", lambda: order.append("nodump")), \
                mock.patch.object(selfprotect, "prepare_gate", lambda: order.append("datakey")), \
                mock.patch.object(gate, "_forbid_processes", lambda *a: None), \
                mock.patch.dict(gate._seccomp_state, {"on": True}):
            gate._barriers()
        self.assertEqual(order, ["nodump", "lock", "datakey"])

    def test_memory_that_cannot_be_locked_is_said_once_and_counted(self):
        out = io.StringIO()
        with mock.patch.object(selfprotect, "lock_memory", lambda: False), \
                mock.patch.dict(selfprotect._memory, {"locked": False, "why": "Cannot allocate memory"}), \
                mock.patch.object(gate, "_no_core_dumps", lambda: None), mock.patch("sys.stdout", out):
            self.assertFalse(gate.secure_memory("arx-gate"))
            self.assertFalse(gate.secure_memory("arx-gate"))
        self.assertEqual(out.getvalue().count("swap"), 1)
        self.assertIn("arx-gate.lock_memory", vitals.silenced_status()["where"])

    def test_the_relay_locks_its_memory_before_it_loads_anything(self):
        order = []
        with mock.patch.object(gate, "secure_memory", lambda who: order.append(("memory", who))), \
                mock.patch.object(gaterelay, "preload", lambda cfg: order.append("load")), \
                mock.patch("arx.config.load_config", lambda: {}), \
                mock.patch.object(selfprotect, "_stat", lambda pid: None):
            self.assertEqual(gaterelay.run(["/sys/fs/bpf/arx-sec-1"]), 1)
        self.assertEqual(order, [("memory", gaterelay.UNIT), "load"])

    def test_the_relay_unit_has_no_core_dumps_and_unlimited_locked_memory(self):
        from test_0112_gaterelay import StartRelay
        _why, _maps, _stopped, cmds = StartRelay("test_registered_in_every_set_when_it_holds").run_with()
        self.assertIn("LimitCORE=0", cmds[0])
        self.assertIn("LimitMEMLOCK=infinity", cmds[0])


class APassIsOfTheProcessThatGotIt(unittest.TestCase):
    def keeper(self, start):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.grants = {"t0k": {"exp": time.time() + 60, "pid": 4242, "start": start, "op": "protect unlock"}}
        return k

    def test_the_same_pid_with_another_start_is_not_it(self):
        with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 77)):
            self.assertIsNotNone(self.keeper(77)._grant("t0k", 4242))
            self.assertIsNone(self.keeper(76)._grant("t0k", 4242))     # el mismo número, otro proceso
            self.assertIsNone(self.keeper(None)._grant("t0k", 4242))   # anotado sin arranque: no es ninguno vivo
        with mock.patch.object(selfprotect, "_stat", lambda pid: None):
            self.assertIsNone(self.keeper(77)._grant("t0k", 4242))     # ya no está


if __name__ == "__main__":
    unittest.main()
