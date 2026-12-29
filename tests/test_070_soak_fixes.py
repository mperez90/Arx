"""Lo que destapó el soak de 0.1.0rc4 (Ubuntu 24.04, Debian 13, Rocky 9): los systemd-run de mantenimiento
hablaban a systemd en nombre de arx.service (ruido en el diario a cada actualización)."""
import os

os.environ["ARX_LANG"] = "es"

import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import struct  # noqa: E402

from arx import runcmd  # noqa: E402
from arx.modules import exfil, maintenance, nftnl, trust  # noqa: E402


class LauncherEnv(unittest.TestCase):
    def test_systemd_run_does_not_inherit_the_notify_socket(self):
        env = {"PATH": "/usr/bin", "NOTIFY_SOCKET": "/run/systemd/notify", "WATCHDOG_USEC": "60000000",
               "WATCHDOG_PID": "42", "LANG": "C.UTF-8"}
        launched = {}

        class Fake:
            def __init__(self, argv, cwd=None, env=None, **kw):
                launched["env"], launched["argv"] = env, argv
                self.pid, self.returncode = 1, 0

        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(maintenance, "_in_arx_service", lambda: True), \
                mock.patch.object(runcmd, "tool", lambda name: f"/usr/bin/{name}"), \
                mock.patch.object(maintenance.subprocess, "Popen", Fake):
            proc = maintenance.Popen(["dpkg-query", "-S", "/usr/bin/apt"])
            proc._lock.release() if getattr(proc, "_lock", None) and proc._lock.locked() else None
        self.assertEqual(launched["argv"][0], "/usr/bin/systemd-run")
        self.assertNotIn("NOTIFY_SOCKET", launched["env"])
        self.assertNotIn("WATCHDOG_USEC", launched["env"])
        # revisión de sudopath (S2): systemd-run va con el entorno ya preparado (el que hereda lo del scope), no con
        # el del servicio: ni su PATH ni su LANG
        self.assertEqual(launched["env"], {"PATH": runcmd.SYSTEM_PATH, "LC_ALL": "C"})
        # lo que corre en el scope: por su ruta del sistema y con el entorno mínimo (no el PATH del servicio)
        self.assertEqual(launched["argv"][launched["argv"].index("--") + 1:], ["/usr/bin/dpkg-query", "-S", "/usr/bin/apt"])
        self.assertIn(f"--setenv=PATH={runcmd.SYSTEM_PATH}", launched["argv"])
        self.assertNotIn("--setenv=LANG=C.UTF-8", launched["argv"])


class TheOrderArrivesAsWritten(unittest.TestCase):
    """systemd-run sustituye «${…}» según su versión: el formato de dpkg-query tiene que llegar tal cual."""
    ASK = ["/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Version}\n"]

    def setUp(self):
        fd, self.runner = tempfile.mkstemp()
        os.close(fd)
        self.addCleanup(os.unlink, self.runner)
        self.asked, self.says = [], "systemd 259 (259.5-0ubuntu3.4)\n+PAM +AUDIT\n"
        for patcher in (mock.patch.object(maintenance, "_run_version", [None, 0]),
                        mock.patch.object(runcmd, "tool", lambda name: self.runner),
                        mock.patch.object(runcmd, "run", self._run)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _run(self, argv, **_kw):
        self.asked.append(argv)
        if isinstance(self.says, Exception):
            raise self.says
        return subprocess.CompletedProcess(argv, 0, self.says, "")

    def _launch(self, argv=None):
        argv = argv or self.ASK
        launch = maintenance._scope_launch(argv, "/", {})[0]
        cut = launch.index("--")
        self.assertEqual(launch[cut + 1:], argv)
        return launch[:cut]

    def test_since_254_it_is_told_not_to_expand(self):
        for text in ("systemd 259 (259.5-0ubuntu3.4)", "systemd 254 (254)", "systemd 258~rc2 (258~rc2-1)"):
            with self.subTest(text):
                maintenance._run_version[:] = [None, 0]
                self.says = text
                self.assertIn("--expand-environment=no", self._launch())

    def test_an_older_one_does_not_know_the_option(self):
        self.says = "systemd 252 (252.39-1~deb12u1)"
        self.assertNotIn("--expand-environment=no", self._launch())

    def test_an_order_without_variables_asks_nothing(self):
        self.assertNotIn("--expand-environment=no", self._launch(["/usr/bin/dpkg-query", "-S", "/usr/bin/tar"]))
        self.assertEqual(self.asked, [])

    def test_the_version_is_asked_once_for_each_file(self):
        self._launch()
        self._launch()
        self.assertEqual(len(self.asked), 1)
        with open(self.runner, "w") as f:  # el paquete de systemd se actualizó
            f.write("other")
        self.says = "systemd 252 (252)"
        self.assertNotIn("--expand-environment=no", self._launch())
        self.assertEqual(len(self.asked), 2)

    def test_a_version_that_was_not_read_is_asked_again(self):
        for says in ("", "what", "systemd x", subprocess.TimeoutExpired("systemd-run", 10), OSError("no")):
            with self.subTest(repr(says)):
                self.says = says
                self.assertNotIn("--expand-environment=no", self._launch())
        self.says = "systemd 259 (259)"
        self.assertIn("--expand-environment=no", self._launch())


class TrustMemo(unittest.TestCase):
    """Tras actualizar libc6, cada servicio queda en revisión y cada barrido releía la caché de confianza por servicio
    y librería (Debian 13, 0,72 % de CPU en reposo). Lo decidido se recuerda mientras no cambie la base de paquetes ni
    el fichero de confianza."""

    def setUp(self):
        trust._memo.clear()
        self.addCleanup(trust._memo.clear)
        self.calls = 0
        self.gen = "g1"

        def cached(pkg, deep=False):
            self.calls += 1
            return {"score": 1.0, "trusted": True, "checks": []}
        for target, name, value in ((trust, "cached", cached),
                                    (trust.pkgdb, "generation", lambda: self.gen),
                                    (trust.config, "_file_sig", lambda p: ("sig",))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_a_decided_verdict_is_not_recomputed_every_sweep(self):
        for _ in range(5):
            self.assertEqual(trust.assess_async("nginx")["state"], "done")
        self.assertEqual(self.calls, 1)

    def test_a_new_package_version_is_judged_again(self):
        trust.assess_async("nginx")
        self.gen = "g2"                      # dpkg cambió: otra versión puede haber llegado
        trust.assess_async("nginx")
        self.assertEqual(self.calls, 2)

    def test_without_a_package_generation_nothing_is_remembered(self):
        self.gen = None
        trust.assess_async("nginx")
        trust.assess_async("nginx")
        self.assertEqual(self.calls, 2)


def _obj(table: str, name: str, nbytes: int, typ: int = nftnl.NFT_OBJECT_COUNTER) -> bytes:
    data = nftnl._attr(nftnl.NFTA_COUNTER_BYTES, struct.pack("!Q", nbytes)) + \
        nftnl._attr(nftnl.NFTA_COUNTER_PACKETS, struct.pack("!Q", 7))
    body = struct.pack("=BBH", 1, 0, 0) + nftnl._attr(nftnl.NFTA_OBJ_TABLE, table.encode() + b"\0") + \
        nftnl._attr(nftnl.NFTA_OBJ_NAME, name.encode() + b"\0") + \
        nftnl._attr(nftnl.NFTA_OBJ_TYPE, struct.pack("!I", typ)) + nftnl._attr(nftnl.NFTA_OBJ_DATA | 0x8000, data)
    return struct.pack("=IHHII", 16 + len(body), (nftnl.NFNL_SUBSYS_NFTABLES << 8) | nftnl.NFT_MSG_NEWOBJ,
                       nftnl.NLM_F_MULTI, 1, 0) + body


class NetlinkCounters(unittest.TestCase):
    """exfil leía sus contadores con un `nft -j list counters` cada ~50 s (1,2 procesos por minuto en reposo): ahora por
    netlink (NFT_MSG_GETOBJ), comprobado contra nft en los núcleos de Ubuntu 24.04, Debian 13 y Rocky 9."""

    def test_named_counters_of_the_table(self):
        done = struct.pack("=IHHII", 20, nftnl.NLMSG_DONE, nftnl.NLM_F_MULTI, 1, 0) + b"\0" * 4
        reply = _obj("arx", "tx_nginx", 12345) + _obj("arx", "tx_sshd", 9) + _obj("other", "tx_x", 1) + \
            _obj("arx", "q1", 5, typ=2) + done
        got, state = nftnl.parse_counters(reply)
        self.assertEqual(state, "done")
        self.assertEqual(got, {"tx_nginx": (12345, 7), "tx_sshd": (9, 7)})

    def test_exfil_uses_netlink_and_falls_back_to_nft(self):
        with mock.patch.object(nftnl, "counters", lambda: {"tx_a": (10, 1), "other": (3, 1)}), \
                mock.patch.object(exfil.subprocess, "run", lambda *a, **k: self.fail("nft no hace falta")):
            self.assertEqual(exfil.read_counters(), {"tx_a": 10})
        with mock.patch.object(nftnl, "counters", lambda: nftnl.ABSENT):
            self.assertEqual(exfil.read_counters(), {})

        class R:
            stdout = '{"nftables": [{"counter": {"name": "tx_b", "bytes": 4}}]}'
        with mock.patch.object(nftnl, "counters", lambda: None), \
                mock.patch.object(exfil.subprocess, "run", lambda *a, **k: R()):
            self.assertEqual(exfil.read_counters(), {"tx_b": 4})


class RoleModels(unittest.TestCase):
    """Kimi (2026-12-09): kimi-k3.1-pro-highspeed clasifica (1,7 s), kimi-k3.1-pro decide (con más razonamiento); la
    serie K2 se retira a finales de 2026. Lo que elegiste tú se respeta."""

    def test_setup_writes_the_split_only_where_it_knows_one(self):
        from arx.modules import setup
        got = setup._role_models(None, {"kimi": "kimi-k3.1-pro", "openai": "gpt-5.4-mini"})
        self.assertEqual(got, {"triage": {"kimi": "kimi-k3.1-pro-highspeed"}, "decision": {"kimi": "kimi-k3.1-pro"},
                               "critical": {"kimi": "kimi-k3.1-pro"}})
        mine = setup._role_models({"triage": {"kimi": "kimi-k3"}}, {"kimi": "kimi-k3.1-pro"})
        self.assertEqual(mine["triage"], {"kimi": "kimi-k3"})
        self.assertEqual(setup._role_models(None, {"kimi": "kimi-k2.6"}), {})


class AuditdBlindByDisk(unittest.TestCase):
    """B100 (ATT&CK): una prueba llenó el disco y auditd dejó de escribir 45 min sin que Arx lo notara."""

    def tearDown(self):
        from arx.modules import sensors
        sensors._auditd_alarm.clear()

    def test_auditd_saying_it_suspends_is_high(self):
        from arx.modules import sensors
        line = ('{"_COMM":"auditd","_EXE":"/usr/sbin/auditd","MESSAGE":"Audit daemon is suspending logging due to '
                'no space left on logging partition."}')
        forged = line.replace("/usr/sbin/auditd", "/tmp/auditd")
        with mock.patch.object(sensors, "sshd_exes_filter", lambda: {"/usr/sbin/sshd"}):
            sensors._sshd_entries(forged)
            self.assertEqual(sensors._auditd_alarm, [])                  # otro programa que se llama auditd: no
            sensors._sshd_entries(line)
        f = sensors.auditd_space_findings(statvfs=lambda p: mock.Mock(f_bavail=10 << 20, f_frsize=4096))
        self.assertEqual([x["fp_key"].split("|")[1] for x in f], ["suspended"])
        self.assertEqual(f[0]["sev"], "high")

    def test_low_space_warns_before_it_stops(self):
        from arx.modules import sensors
        low = sensors.auditd_space_findings(statvfs=lambda p: mock.Mock(f_bavail=(80 << 20) // 4096, f_frsize=4096))
        self.assertEqual([x["fp_key"] for x in low], ["audit_blind|space"])
        ok = sensors.auditd_space_findings(statvfs=lambda p: mock.Mock(f_bavail=(5 << 30) // 4096, f_frsize=4096))
        self.assertEqual(ok, [])
        self.assertIn("_COMM=auditd", sensors._follow_cmd(None))


if __name__ == "__main__":
    unittest.main()
