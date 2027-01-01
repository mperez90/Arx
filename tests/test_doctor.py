"""M6 · `arx doctor`: una orden que dice si Arx protege de verdad este servidor, qué falla y cómo arreglarlo.

Un host sano simulado da todo ✓ y exit 0; cada avería simulada da el estado esperado y un arreglo; `--json` es
estable; el código de salida es 0 / 1 / 2; ninguna comprobación tumba a las demás; solo lee (salvo `--model` y
`--send-test`). Corre con:  python -m unittest discover -s tests
"""
import atexit
import os
import shutil
import re

os.environ["ARX_LANG"] = "es"  # como el resto de la suite: el idioma se fija antes de importar nada (ver Host.setUp)

import io
import json
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from arx import runcmd  # noqa: E402
from arx.modules import doctor as _doctor  # noqa: E402

DEFAULT_BUDGET_S = _doctor.BUDGET_S
NOW = datetime(2026, 11, 16, 12, 0, 0, tzinfo=timezone.utc)
BOOT = NOW.timestamp() - 100000.0
IDS = ["version", "service", "kernel_hooks", "gate_pin", "gate_secrets",
       "dest_keys",       # 0.1.3: quién guarda los secretos de destino y si falta alguno
       "peer_identity",   # 0.1.2 · V1 (peerid): si el gate puede saber quién tiene el otro extremo de cada conexión
       "exec_watch", "file_watch", "vitals", "auditd", "maintenance", "baseline", "self", "model",
       "alerts", "accounts",       # alta12 (5): con cuentas y sin accounts.require_key, se propone la llave
       "tpm_half",                  # la mitad del TPM: en uso, cerrada en este arranque, su unidad puesta
       "boot",                      # quién respondió por este arranque
       "tpm_chip",                  # el chip y su certificado de fábrica
       "witness", "export", "hardening", "telemetry", "mac", "host", "repo_keys",
       "blocks",   # 0.1.2 (contención-identidad, revisión O9): los bloqueos de ufw que sobrevivirían a Arx
       "fuse",     # 0.1.2 · límites (L4-7): user_allow_other deja a un usuario montar un FUSE que root lee
       "packages", "log_anchor", "life",   # 0.1.2 · lim-confianza (L3-1, L3-2): manifiestos y ancla externa del registro
       "tpm",                      # revisión de L3 (R6): el estado del gate sellado al TPM y la atadura de arranque
       "switches",                 # 0.1.2: los interruptores del núcleo que usan los programas de Arx
       "process_guard",            # 0.1.2: lo que el núcleo guarda de los procesos de Arx
       "kshield",                  # 0.1.2: un programa del escudo del núcleo que no cargó, con su porqué
       "privileged",               # 0.1.2: los programas que dan poderes se comparan antes de que corran
       "valuable",                 # 0.1.2: el presupuesto de cada árbol valioso (aprendiendo, fijado o el suyo)
       "own_sockets",              # 0.1.2: las conexiones de Arx pasan por delante de sus propios bloqueos
       "dns_boot",                 # 0.1.2: el vigía del DNS desde el arranque (arx-dnsearly)
       "samba",                    # S4 (cuarta revisión de detección): los rechazos de Samba, dentro de smbd
       "logins",                   # 0.1.3: cada acceso por SSH, entre sshd, el núcleo y libcrypt
       "yara",                     # rev-cierre (yara): con qué motor juzga arx scan las reglas importadas
       "dnf5",                     # con qué lee Arx los paquetes antes de que dnf5 los instale
       "custody"]                  # lo que está en custodia: cerrado, y con quién firme


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    return d


class Host(unittest.TestCase):
    """Un host sano, simulado, con las costuras de `doctor` sustituidas. Cada prueba rompe una cosa."""

    SLICE = "systemctl show arx-maintenance.slice -p LoadState -p FragmentPath -p MemoryMax"

    def setUp(self):
        self.d = _isolate(self)
        from arx import config, i18n
        from arx.modules import (baseline, canaries, dnsearly, doctor, extanchor, fusefence, guard, hardening, mac, response,
                                 selinux, sensors, service)
        self.doc, self.config, self.guard, self.service = doctor, config, guard, service
        self.selinux_mode, self.aa = ["disabled"], [None]  # ni el SELinux ni el AppArmor del host que corre las pruebas
        i18n.set_lang("en")  # los textos se comprueban en inglés; la traducción la cubre la prueba del catálogo
        self.addCleanup(i18n.set_lang, "es")
        self.cmds: list = []
        self.outside: list = []
        self.untrusted: list = []
        self.writers: list = []
        self.mine: list = []     # B1 (rev-sudopath3): quién puede escribir el intérprete o el paquete de Arx (pip)
        self.answers = {  # argv (como texto) → (código, salida); lo que no está contesta «no existe»
            "systemctl show arx -p ActiveState -p SubState -p NRestarts -p ActiveEnterTimestampMonotonic":
                (0, "ActiveState=active\nSubState=running\nNRestarts=0\nActiveEnterTimestampMonotonic=90000000000\n"),
            "systemctl is-active auditd": (0, "active\n"),
            "auditctl -l": (0, "-w /etc/passwd -p wa -k arx_ident\n-a always,exit -S openat -k arx_denied\n"
                               "-w /etc/sudoers -p wa -k arx_cfg\n"),
            self.SLICE: (0, "LoadState=loaded\nFragmentPath=/etc/systemd/system/arx-maintenance.slice\n"
                            "MemoryMax=536870912\n"),
            "systemd-run --system --scope --quiet --collect --slice=arx-maintenance.slice -- true": (0, ""),
            "systemctl is-active arx-revive.timer": (0, "active\n"),
            "timedatectl show -p NTPSynchronized --value": (0, "yes\n"),
            "nft list tables": (0, "table inet arx\ntable inet filter\n"),
            "systemctl show arx-dnsearly.service -p ActiveState": (0, "ActiveState=active\n"),
            "nft -t list sets": (0, "table inet arx {\n\tset block_ipv4 {\n\t}\n\tset block_ipv6 {\n\t}\n\tset ok4 {\n\t}\n\tset watched2 {\n\t}\n}\n"
                                 "table inet filter {\n\tset blackhole {\n\t}\n}\n"),
        }

        def run(argv, timeout=8):
            self.cmds.append(list(argv))
            return self.answers.get(" ".join(argv))
        self.state = config.state_dir()
        self.log = os.path.join(self.d, "audit.log")
        open(self.log, "w").write("x" * 100)
        st = os.stat(self.log)
        (self.state / "audit-tail.json").write_text(json.dumps({"dev": st.st_dev, "ino": st.st_ino, "off": 100}))
        self.timer = os.path.join(self.d, "arx-revive.timer")
        open(self.timer, "w").write("[Timer]\n")
        self.watch = {"process": {"mode": "netlink", "lost": 0, "capture": {"mode": "full", "captured": 120,
                                                                          "dropped": 0, "overflow": 0}},
                      "sensitive_files": {"mode": "full", "failed": []},
                      # 0.1.2 (04-A1/A2/A3): la salud del guardián, sana
                      "vitals": {"sensors": {"exec": {"state": "ok", "restarts": 0}}, "detectors": {},
                                 "sweep": {"failing": 0}, "disk": {"free": 10 * 1024 ** 3, "low": False, "full": False},
                                 "log_queue": {"waiting": 0, "dropped": 0}},
                      "at": (NOW - timedelta(seconds=12)).isoformat(timespec="seconds")}
        self.base = {"meta": {"sealed": True, "samples": 5, "updated": (NOW - timedelta(days=2)).isoformat()},
                     "sets": {}, "integrity_files": {f"/etc/f{i}": {} for i in range(10)}}
        (self.state / "vault").mkdir(parents=True, exist_ok=True)
        (self.state / "vault" / "manifest.json").write_text(json.dumps({f"/etc/f{i}": "x.bak" for i in range(10)}))
        (self.state / "self.json").write_text(json.dumps({"/etc/systemd/system/arx.service": "abc"}))
        self.free = [10 * 1024 ** 3]
        self.dpkg_busy = [False]
        self.root = [True]
        self.which = {"auditctl": "/usr/sbin/auditctl"}
        self.findings: list = []
        self.hardening = {"score": 91, "max": 100, "todo": [], "checked": 24}
        self.dns_units = [True, True]
        self.dns = {"same_boot": True, "at": NOW.timestamp() - 3, "listening": True, "bound": True, "rule": True,
                    "error": None, "spans": [(BOOT + 4.0, NOW.timestamp() - 3)], "resolved": {}, "before_at": BOOT + 4.5,
                    "before": frozenset(), "net_up": False, "boot_s": 4.4, "refused": 0, "refused_at": None,
                    "started": BOOT + 3.9,
                    "answers": 812, "restart": None, "pid": 400, "code": "x"}
        config.save_config({"providers": {"openai": "gpt-test"}, "fallback_order": ["openai"],
                            "notify": {"webhook_url": "https://hooks.example/x"}, "telemetry": {"consent": "no"},
                            "witness": {"targets": [{"url": "https://w.example:8445", "pin": "ab" * 32,
                                                     "name": "casa"}]}})
        (self.state / "witness_state.json").write_text(json.dumps(
            {"targets": {"https://w.example:8445": {"last_ok": NOW.timestamp() - 30}}}))
        # 0.1.3: el relevo lo oye y tiene por dónde avisar (el reloj de esto es el real)
        extanchor._save({**extanchor.load(), "life": {"at": time.time() - 60, "alerts": True}})
        config.save_secrets({"openai": "sk-test-0123456789abcdef"})
        (self.state / "notify_status.json").write_text(json.dumps(
            {"webhook": {"at": (NOW - timedelta(hours=3)).isoformat(timespec="seconds"), "ok": True}}))
        for obj, name, value in [
                # el plazo real tiene sus propias pruebas: en las demás, una máquina ocupada no cambia el resultado
                (doctor, "BUDGET_S", 60.0),
                (doctor, "_run", run), (doctor, "_now", lambda: NOW), (doctor, "_uptime_s", lambda: 100000.0),
                (doctor, "_systemd", lambda: True), (doctor, "_is_root", lambda: self.root[0]),
                (doctor, "REVIVE_TIMER", self.timer), (doctor, "CGROUP2_MARK", self.log),
                (doctor, "_dpkg_busy", lambda: self.dpkg_busy[0]),
                (runcmd, "tool", lambda c: self.which.get(c)),
                (doctor.shutil, "disk_usage", lambda p: type("U", (), {"free": self.free[0]})()),
                (doctor.platform, "release", lambda: "6.8.0-test"),
                (guard, "watch_status", lambda: self.watch), (guard, "mode_seen", lambda: True),
                (service, "_runs_from_package", lambda: True), (service, "self_check", lambda: list(self.findings)),
                (baseline, "load", lambda: self.base), (response, "load_findings", lambda: {}),
                (canaries, "_load", lambda: {"canaries": []}), (sensors, "_audit_log_path", lambda: self.log),
                (selinux, "mode", lambda: self.selinux_mode[0]), (mac, "apparmor_profiles", lambda path=None: self.aa[0]),
                (mac, "selinux_config", lambda path=None: (None, "targeted")),
                (mac, "permissive_domains", lambda ptype="targeted": set()),
                (hardening, "score", lambda items=None: dict(self.hardening)),
                # L4-7: ni la configuración de FUSE ni los montajes del host que corre las pruebas
                (fusefence, "conf_allows_other", lambda paths=None: None), (fusefence, "untrusted_mounts", lambda: ()),
                # 0.1.2: el vigía del DNS desde el arranque, instalado y escuchando desde antes de la red
                (doctor, "_dns_watch_units", lambda: tuple(self.dns_units)),
                # ni los programas que el host que corre las pruebas tiene en /usr/local (docker en macOS)
                (doctor, "outside_tools", lambda: list(self.outside)),
                # ni sus ficheros de entorno ni quién escribe en su /usr/local (en macOS, el usuario: Homebrew)
                (runcmd, "untrusted_env_files", lambda: list(self.untrusted)),
                (runcmd, "usr_local_writers", lambda: list(self.writers)),
                # ni quién puede escribir el árbol del que corren las pruebas (no es de root)
                (service, "install_writers", lambda: list(self.mine)),
                (dnsearly, "store", lambda force=False: self.dns)]:
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def checks(self, **opts) -> dict:
        got = {c["id"]: c for c in self.doc.run_checks(**opts)}
        # una comprobación que no llegó a contestar no es un resultado: que la prueba diga cuál y por qué
        self.assertEqual([c for c in got.values() if "this check could not run" in str(c["detail"])
                          or "no answer within" in str(c["detail"])], [])
        return got

    def check(self, id_, **opts) -> dict:
        return self.checks(**opts)[id_]


class HealthyHostTests(Host):
    def test_a_healthy_host_is_all_green_with_exit_zero(self):
        result = self.doc.run_checks()
        self.assertEqual([c["id"] for c in result], IDS)
        self.assertEqual({c["id"]: c["status"] for c in result}, {i: "ok" for i in IDS}, result)
        self.assertEqual(self.doc.exit_code(result), 0)
        self.assertTrue(all(c["fix"] == "" for c in result))

    def test_json_is_stable_and_has_the_agreed_shape(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = self.doc.run(as_json=True)
        data = json.loads(buf.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(list(data), ["checks", "summary"])
        self.assertEqual([c["id"] for c in data["checks"]], IDS)
        self.assertTrue(all(sorted(c) == ["detail", "fix", "id", "status"] for c in data["checks"]))
        self.assertEqual(data["summary"], {"ok": len(IDS), "warn": 0, "fail": 0, "exit": 0})
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            self.doc.run(as_json=True)
        self.assertEqual(buf.getvalue(), buf2.getvalue())  # mismo host, misma salida

    def test_the_text_output_has_one_line_per_check_and_the_fix_only_when_it_is_not_ok(self):
        text = self.doc.render(self.doc.run_checks())
        self.assertEqual(sum(1 for line in text.splitlines() if line.startswith("  ✓ ")), len(IDS))
        self.assertNotIn("fix:", text)
        self.service.self_check = lambda: [{"kind": "self_tamper", "detail": "files differ: /usr/lib/arx/arx.pyz"}]
        broken = self.doc.render(self.doc.run_checks())
        self.assertIn("  ✗ self", broken)
        self.assertEqual(sum(1 for line in broken.splitlines() if "fix:" in line), 1)

    def test_it_only_reads(self):
        """Ninguna orden que cambie algo: solo `show`, `is-active`, `list`, `-l`, y el scope de prueba."""
        self.doc.run_checks()
        for argv in self.cmds:
            joined = " ".join(argv)
            self.assertFalse(any(w in joined for w in ("restart", "start ", "stop", "enable", "delete", "add ", "flush")),
                             joined)

    def test_exit_codes_follow_the_worst_check(self):
        ok = {"id": "a", "status": "ok", "detail": "", "fix": ""}
        warn = {**ok, "status": "warn"}
        fail = {**ok, "status": "fail"}
        self.assertEqual([self.doc.exit_code(x) for x in ([ok], [ok, warn], [warn, fail], [fail, ok])], [0, 1, 2, 2])


class WitnessTests(Host):
    """W8 (0.1.0): ¿alguien de fuera notaría que Arx se para? ¿El registro sigue intacto?"""

    def test_no_witness_is_a_warning_with_the_way_to_get_one(self):
        cfg = self.config.load_config_disk()
        cfg.pop("witness")
        self.config.save_config(cfg)
        c = self.check("witness")
        self.assertEqual(c["status"], "warn")
        self.assertIn("witness install", c["fix"])

    def test_a_witness_that_stopped_accepting_beats_is_a_failure(self):
        (self.state / "witness_state.json").write_text(json.dumps(
            {"targets": {"https://w.example:8445": {"last_ok": NOW.timestamp() - 900, "last_error": "timed out"}}}))
        c = self.check("witness")
        self.assertEqual(c["status"], "fail")
        self.assertIn("timed out", c["detail"])

    def test_a_long_interval_is_not_a_dead_witness(self):
        """Revisión de la fase 3: con interval_s = 600, entre latidos doctor daba FAIL a un testigo sano."""
        cfg = self.config.load_config_disk()
        cfg["witness"]["interval_s"] = 600
        self.config.save_config(cfg)
        (self.state / "witness_state.json").write_text(json.dumps(
            {"targets": {"https://w.example:8445": {"last_ok": NOW.timestamp() - 500}}}))
        self.assertEqual(self.check("witness")["status"], "ok")

    def test_a_tampered_incident_log_is_a_failure(self):
        from arx.modules import response
        for i in range(3):
            response.record({"kind": "incident", "sev": "low", "detail": f"x{i}"})
        path = response._incidents_path()
        path.write_text(path.read_text().replace("x1", "y1"))
        c = self.check("witness")
        self.assertEqual(c["status"], "fail")
        self.assertIn("log verify", c["fix"])


class VersionTests(Host):
    def test_old_python_is_a_warning(self):
        with mock.patch.object(self.doc.sys, "version_info", (3, 9, 18)):
            c = self.check("version")
        self.assertEqual(c["status"], "warn")
        self.assertIn("3.10", c["fix"])

    def test_it_says_how_it_was_installed(self):
        from arx.modules import pkgdb
        with mock.patch.object(pkgdb, "backend", lambda: "dpkg"):
            self.assertIn("package (deb)", self.check("version")["detail"])
        with mock.patch.object(pkgdb, "backend", lambda: "rpm"):  # W9: instalado con el .rpm
            self.assertIn("package (rpm)", self.check("version")["detail"])
        self.service._runs_from_package = lambda: False
        self.assertIn("source code", self.check("version")["detail"])


class ServiceTests(Host):
    SHOW = "systemctl show arx -p ActiveState -p SubState -p NRestarts -p ActiveEnterTimestampMonotonic"

    def test_a_stopped_service_is_a_failure_with_the_command_to_start_it(self):
        self.answers[self.SHOW] = (0, "ActiveState=inactive\nSubState=dead\nNRestarts=0\n")
        c = self.check("service")
        self.assertEqual(c["status"], "fail")
        self.assertIn("systemctl start arx", c["fix"])

    def test_a_failed_service_too(self):
        self.answers[self.SHOW] = (0, "ActiveState=failed\nSubState=failed\nNRestarts=3\n")
        self.assertEqual(self.check("service")["status"], "fail")

    def test_a_guard_whose_last_sweep_is_old_is_stuck(self):
        self.watch["at"] = (NOW - timedelta(minutes=9)).isoformat(timespec="seconds")
        c = self.check("service")
        self.assertEqual(c["status"], "fail")
        self.assertIn("restart arx", c["fix"])
        self.assertIn("9 min", c["detail"])

    def test_a_clock_that_went_back_is_a_warning(self):
        self.watch["at"] = (NOW + timedelta(hours=2)).isoformat(timespec="seconds")
        c = self.check("service")
        self.assertEqual(c["status"], "warn")
        self.assertIn("moved backwards", c["detail"])
        self.assertIn("timedatectl", c["fix"])

    def test_a_sweep_just_under_the_limit_is_fine(self):
        self.watch["at"] = (NOW - timedelta(seconds=290)).isoformat(timespec="seconds")
        self.assertEqual(self.check("service")["status"], "ok")

    def test_no_sweep_reported_yet_is_a_warning_not_ok(self):
        self.watch.pop("at")
        self.assertEqual(self.check("service")["status"], "warn")

    def test_automatic_restarts_are_a_warning(self):
        self.answers[self.SHOW] = (0, "ActiveState=active\nSubState=running\nNRestarts=4\n"
                                      "ActiveEnterTimestampMonotonic=90000000000\n")
        c = self.check("service")
        self.assertEqual(c["status"], "warn")
        self.assertIn("4 automatic restart", c["detail"])

    def test_the_mode_and_uptime_are_shown(self):
        c = self.check("service")
        self.assertIn("protect (--enforce)", c["detail"])
        self.assertIn("up ", c["detail"])
        self.guard.mode_seen = lambda: False
        self.assertIn("observe", self.check("service")["detail"])

    def test_without_systemd_it_says_so_instead_of_pretending(self):
        with mock.patch.object(self.doc, "_systemd", lambda: False):
            c = self.check("service")
        self.assertEqual(c["status"], "warn")

    def test_systemd_not_answering_is_a_warning(self):
        self.answers.pop(self.SHOW)
        self.assertEqual(self.check("service")["status"], "warn")


class WatcherTests(Host):
    def test_the_kernel_connector_missing_is_a_failure(self):
        self.watch["process"] = {"mode": "unavailable", "capture": {"mode": "unavailable"}}
        c = self.check("exec_watch")
        self.assertEqual(c["status"], "fail")
        self.assertTrue(c["fix"])

    def test_the_sweep_fallback_or_partial_capture_is_a_warning(self):
        for process in ({"mode": "scan", "capture": {"mode": "full"}}, {"mode": "netlink", "capture": {"mode": "partial"}},
                        {"mode": "netlink", "capture": {"mode": "degraded"}}):
            self.watch["process"] = process
            self.assertEqual(self.check("exec_watch")["status"], "warn", process)

    def test_lost_events_are_a_warning(self):
        self.watch["process"]["lost"] = 7
        c = self.check("exec_watch")
        self.assertEqual(c["status"], "warn")
        self.assertIn("7 lost", c["detail"])

    def test_nothing_reported_is_a_warning_never_ok(self):
        self.watch.pop("process")
        self.watch.pop("sensitive_files")
        self.assertEqual((self.check("exec_watch")["status"], self.check("file_watch")["status"]), ("warn", "warn"))

    def test_file_watch_unavailable_partial_and_failed_marks(self):
        for files, status in (({"mode": "unavailable"}, "fail"), ({"mode": "partial"}, "warn"),
                              ({"mode": "full", "failed": ["/etc/x"]}, "warn"), ({"mode": "off"}, "fail")):
            self.watch["sensitive_files"] = files
            self.assertEqual(self.check("file_watch")["status"], status, files)

    def test_an_unknown_mode_is_not_taken_for_ok(self):
        self.watch["sensitive_files"] = {"mode": "something-new"}
        self.assertEqual(self.check("file_watch")["status"], "warn")


class DnsBootTests(Host):
    """0.1.2: el vigía del DNS desde el arranque (arx-dnsearly)."""

    def test_listening_from_before_the_network_is_ok_and_says_since_when(self):
        c = self.check("dns_boot")
        self.assertEqual(c["status"], "ok", c)
        self.assertIn("812 DNS answer(s)", c["detail"])
        self.assertIn("since 4 s after boot", c["detail"])

    def test_not_installed_yet_points_to_the_refresh(self):
        self.dns_units[1] = False
        c = self.check("dns_boot")
        self.assertEqual((c["status"], c["fix"]), ("warn", "sudo arx service refresh-maintenance"))

    def test_a_stopped_unit_is_a_failure(self):
        self.answers["systemctl show arx-dnsearly.service -p ActiveState"] = (0, "ActiveState=inactive\n")
        c = self.check("dns_boot")
        self.assertEqual(c["status"], "fail")
        self.assertIn("inactive", c["detail"])

    def test_what_it_wrote_must_be_fresh_and_of_this_boot(self):
        self.dns["at"] = NOW.timestamp() + 0.4             # escrito mientras doctor miraba: es de ahora
        self.assertEqual(self.check("dns_boot")["status"], "ok")
        self.dns["at"] = NOW.timestamp() - 600
        self.assertEqual(self.check("dns_boot")["status"], "fail")
        self.dns.update(at=NOW.timestamp() - 2, same_boot=False)
        self.assertEqual(self.check("dns_boot")["status"], "fail")

    def test_without_its_group_or_its_rule_it_does_not_listen(self):
        self.dns.update(bound=False, error="OSError: busy")
        c = self.check("dns_boot")
        self.assertEqual(c["status"], "fail")
        self.assertIn("NFLOG group 10", c["detail"])
        self.dns.update(bound=True, rule=False)
        c = self.check("dns_boot")
        self.assertEqual(c["status"], "fail")
        self.assertIn("inet arx", c["detail"])

    def test_started_after_the_network_is_a_warning_until_the_next_boot(self):
        self.dns["net_up"] = True
        c = self.check("dns_boot")
        self.assertEqual(c["status"], "warn")
        self.assertIn("next boot", c["fix"])


class AuditdTests(Host):
    def test_not_installed_is_a_failure_with_the_package_of_this_family(self):
        from arx.modules import pkgdb
        self.which.clear()
        with mock.patch.object(pkgdb, "backend", lambda: "dpkg"):
            c = self.check("auditd")
        self.assertEqual(c["status"], "fail")
        self.assertIn("apt-get install auditd", c["fix"])
        with mock.patch.object(pkgdb, "backend", lambda: "rpm"):  # W9: en RHEL el paquete es audit
            self.assertIn("dnf install audit", self.check("auditd")["fix"])

    def test_stopped_is_a_failure_with_the_command(self):
        self.answers["systemctl is-active auditd"] = (3, "inactive\n")
        c = self.check("auditd")
        self.assertEqual(c["status"], "fail")
        self.assertIn("enable --now auditd", c["fix"])

    def test_missing_rules_are_a_failure_that_names_them(self):
        self.answers["auditctl -l"] = (0, "-w /etc/passwd -p wa -k arx_ident\n")
        c = self.check("auditd")
        self.assertEqual(c["status"], "fail")
        self.assertIn("arx_denied", c["detail"])
        self.assertIn("arx_cfg", c["detail"])

    def test_the_canary_rule_is_only_required_when_canaries_exist(self):
        from arx.modules import canaries
        planted = tempfile.NamedTemporaryFile(delete=False)
        self.addCleanup(os.unlink, planted.name)
        with mock.patch.object(canaries, "_load", lambda: {"canaries": [{"path": planted.name}]}):
            c = self.check("auditd")
        self.assertEqual(c["status"], "fail")
        self.assertIn("arx_canary", c["detail"])

    def test_a_deleted_canary_is_a_warning_and_not_a_restart(self):
        """doctor-lab tras files-lab (0.0.9.1): el señuelo se borró; el guardián no vigila lo que no existe, así que la
        regla no puede estar. Era un ✗ que mandaba reiniciar (no lo arregla); borrarlo ya dio su alerta alta."""
        from arx.modules import canaries
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        gone = os.path.join(tmp, ".aws_credentials")
        with mock.patch.object(canaries, "_load", lambda: {"canaries": [{"path": gone}]}):
            c = self.check("auditd")
        self.assertEqual(c["status"], "warn")
        self.assertIn(gone, c["detail"])
        self.assertNotIn("restart", c["fix"])

    def test_an_unreadable_log_is_a_failure(self):
        os.chmod(self.log, 0)
        self.addCleanup(os.chmod, self.log, 0o600)
        if os.access(self.log, os.R_OK):
            self.skipTest("se ejecuta como root: el permiso no se aplica")
        self.assertEqual(self.check("auditd")["status"], "fail")

    def test_a_reader_far_behind_is_a_warning(self):
        st = os.stat(self.log)
        (self.state / "audit-tail.json").write_text(json.dumps({"dev": st.st_dev, "ino": st.st_ino, "off": 0}))
        open(self.log, "w").write("x" * (20 * 1024 * 1024))
        self.assertEqual(self.check("auditd")["status"], "warn")

    def test_without_root_the_rules_cannot_be_read_and_it_says_so(self):
        self.root[0] = False
        c = self.check("auditd")
        self.assertEqual(c["status"], "warn")
        self.assertIn("sudo", c["fix"])

    def test_auditctl_failing_is_a_warning_not_ok(self):
        self.answers["auditctl -l"] = (1, "")
        self.assertEqual(self.check("auditd")["status"], "warn")


class MaintenanceTests(Host):
    def test_no_slice_is_a_failure(self):
        self.answers[self.SLICE] = (0, "LoadState=not-found\nFragmentPath=\nMemoryMax=infinity\n")
        c = self.check("maintenance")
        self.assertEqual(c["status"], "fail")
        self.assertIn("refresh-maintenance", c["fix"])

    def test_a_slice_without_its_unit_file_is_implicit_and_unlimited_so_it_is_a_failure(self):
        """Lab real: con el fichero borrado systemd sigue diciendo «loaded» (un slice implícito, sin límites)."""
        self.answers[self.SLICE] = (0, "LoadState=loaded\nFragmentPath=\nMemoryMax=infinity\n")
        c = self.check("maintenance")
        self.assertEqual(c["status"], "fail")
        self.assertIn("no memory limit", c["detail"])

    def test_a_slice_whose_memory_limit_was_removed_is_a_failure(self):
        self.answers[self.SLICE] = (0, "LoadState=loaded\nFragmentPath=/etc/systemd/system/arx-maintenance.slice\n"
                                       "MemoryMax=infinity\n")
        self.assertEqual(self.check("maintenance")["status"], "fail")

    def test_a_scope_that_cannot_be_created_is_a_failure(self):
        self.answers["systemd-run --system --scope --quiet --collect --slice=arx-maintenance.slice -- true"] = (1, "")
        self.assertEqual(self.check("maintenance")["status"], "fail")

    def test_a_dpkg_that_is_busy_is_a_warning_and_says_arx_waits(self):
        self.dpkg_busy[0] = True
        c = self.check("maintenance")
        self.assertEqual(c["status"], "warn")
        self.assertIn("dpkg is busy", c["detail"])
        self.assertTrue(c["fix"])

    def test_not_knowing_whether_dpkg_is_busy_is_not_a_warning(self):
        self.dpkg_busy[0] = None
        self.assertEqual(self.check("maintenance")["status"], "ok")

    def test_the_test_scope_runs_in_the_maintenance_slice_and_is_collected(self):
        self.check("maintenance")
        probe = [c for c in self.cmds if c[0] == "systemd-run"][0]
        self.assertIn("--collect", probe)
        self.assertIn("--slice=arx-maintenance.slice", probe)


class BaselineTests(Host):
    def test_a_baseline_that_is_still_learning_is_not_a_failure(self):
        from arx.modules import baseline, doctor, service
        with open(os.path.join(tempfile.mkdtemp(), "arx-learn.timer"), "w") as timer:
            self.addCleanup(shutil.rmtree, os.path.dirname(timer.name), True)
        with mock.patch.object(baseline, "load", lambda: {"meta": {"samples": 1, "sample_log": []}}):
            with mock.patch.object(service, "AUTO_TIMER_PATH", timer.name):
                c = doctor.check_baseline({})
            self.assertEqual(c["status"], "warn")
            self.assertIn("1 ", c["detail"])
            with mock.patch.object(service, "AUTO_TIMER_PATH", timer.name + ".no"):
                self.assertEqual(doctor.check_baseline({})["status"], "fail")
            for days, want in ((11, "warn"), (13, "fail")):          # con los 3 días de serie: a los 12 ya no se sella sola
                at = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
                with mock.patch.object(service, "AUTO_TIMER_PATH", timer.name), \
                        mock.patch.object(baseline, "auto_state", lambda: {"started_at": at, "days": 3}):
                    c = doctor.check_baseline({})
                self.assertEqual(c["status"], want)
            self.assertIn("arx learn --seal", c["fix"])

    def test_no_baseline_and_not_sealed_are_failures(self):
        self.base = None
        c = self.check("baseline")
        self.assertEqual(c["status"], "fail")
        self.assertIn("arx learn", c["fix"])
        self.base = {"meta": {"sealed": False, "samples": 1}}
        c = self.check("baseline")
        self.assertEqual(c["status"], "fail")
        self.assertIn("--seal", c["fix"])

    def test_groups_waiting_after_a_migration_are_a_warning_that_names_them(self):
        self.base["meta"]["integrity_pending"] = ["sudoers", "apt_sources"]
        c = self.check("baseline")
        self.assertEqual(c["status"], "warn")
        self.assertIn("apt_sources", c["detail"])
        self.assertIn("arx accept", c["fix"])

    def test_files_without_a_good_copy_in_the_vault_are_a_warning(self):
        (self.state / "vault" / "manifest.json").write_text(json.dumps({"/etc/f0": "x.bak"}))
        self.assertEqual(self.check("baseline")["status"], "warn")

    def test_it_shows_how_many_files_it_watches_and_how_old_the_baseline_is(self):
        c = self.check("baseline")
        self.assertIn("10 integrity file", c["detail"])
        self.assertIn("2 d", c["detail"])


class SelfTests(Host):
    def test_tampering_is_a_failure(self):
        self.findings = [{"kind": "self_tamper", "detail": "Arx's own files differ from its package: /usr/lib/arx/arx.pyz"}]
        c = self.check("self")
        self.assertEqual(c["status"], "fail")
        self.assertIn("arx.pyz", c["detail"])

    def test_a_check_that_could_not_run_is_a_warning_never_ok(self):
        self.findings = [{"kind": "self_check_unavailable", "detail": "Arx could not run dpkg --verify"}]
        self.assertEqual(self.check("self")["status"], "warn")

    def test_an_inactive_revive_timer_is_a_warning(self):
        self.answers["systemctl is-active arx-revive.timer"] = (3, "inactive\n")
        self.assertEqual(self.check("self")["status"], "warn")

    def test_units_that_were_never_sealed_are_a_warning(self):
        (self.state / "self.json").unlink()
        self.assertEqual(self.check("self")["status"], "warn")

    def test_a_copy_that_is_not_the_package_says_the_file_check_was_skipped(self):
        self.service._runs_from_package = lambda: False
        self.assertIn("skipped", self.check("self")["detail"])


class ModelTests(Host):
    def test_no_model_is_only_a_warning_and_says_core_works_without_one(self):
        self.config.save_config({"notify": {"webhook_url": "https://hooks.example/x"}, "telemetry": {"consent": "no"}})
        c = self.check("model")
        self.assertEqual(c["status"], "warn")
        self.assertIn("works without one", c["detail"])

    def test_a_provider_without_a_key_is_a_warning(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.config.save_secrets({})
        os.environ.pop("ARX_OPENAI_API_KEY", None)
        c = self.check("model")
        self.assertEqual(c["status"], "warn")
        self.assertIn("openai", c["detail"])

    def test_the_budget_and_the_valid_verdict_rate_are_shown(self):
        from arx.modules import metrics
        metrics.count_verdicts("openai", 4, 4, "native")
        c = self.check("model")
        self.assertEqual(c["status"], "ok")
        self.assertIn("4/4", c["detail"])
        self.assertIn("budget used today: 0/", c["detail"])

    def test_a_rate_below_one_hundred_percent_is_a_warning(self):
        from arx.modules import metrics
        metrics.count_verdicts("kimi", 4, 3, "fallback")
        self.assertEqual(self.check("model")["status"], "warn")

    def test_the_live_check_asks_for_a_structured_verdict_and_spends_one_query(self):
        from arx import engine
        calls = []

        def ask_json(self_, messages, system, schema, name="result", max_tokens=None):
            calls.append((schema["required"], name))
            return {"verdicts": [{"id": "doctor-test", "verdict": "unknown", "confidence": 0, "reason": "test"}]}, \
                "openai", "native"
        before = self.guard._budget_left({"llm_daily_budget": 48})
        with mock.patch.object(engine.Engine, "ask_json", ask_json):
            c = self.check("model", model=True)
        self.assertEqual(c["status"], "ok")
        self.assertIn("valid verdict from openai (native)", c["detail"])
        self.assertEqual(calls, [(["verdicts"], "verdicts")])
        self.assertEqual(before - self.guard._budget_left({"llm_daily_budget": 48}), 1)

    def test_the_live_check_is_off_by_default_and_spends_nothing(self):
        from arx import engine
        with mock.patch.object(engine.Engine, "ask_json", side_effect=AssertionError("no debe llamarse")):
            self.assertEqual(self.check("model")["status"], "ok")

    def test_a_model_that_is_down_is_a_failure_of_the_live_check(self):
        from arx import engine
        with mock.patch.object(engine.Engine, "ask_json", side_effect=engine.ProviderError("no provider responded")):
            c = self.check("model", model=True)
        self.assertEqual(c["status"], "fail")
        self.assertIn("no provider answered", c["detail"])

    def test_an_answer_that_is_not_a_valid_verdict_is_a_warning(self):
        from arx import engine
        with mock.patch.object(engine.Engine, "ask_json", lambda *a, **k: ({"verdicts": [{"id": "x"}]}, "kimi", "native")):
            c = self.check("model", model=True)
        self.assertEqual(c["status"], "warn")
        self.assertIn("kimi", c["detail"])

    def test_no_budget_left_skips_the_live_check_and_says_so(self):
        self.config.save_config({"providers": {"openai": "m"}, "fallback_order": ["openai"], "llm_daily_budget": 0,
                                 "notify": {"webhook_url": "https://hooks.example/x"}, "telemetry": {"consent": "no"}})
        c = self.check("model", model=True)
        self.assertEqual(c["status"], "warn")
        self.assertIn("skipped", c["detail"])


class AlertsTests(Host):
    def test_no_channel_is_a_warning(self):
        self.config.save_config({"providers": {"openai": "m"}, "fallback_order": ["openai"], "telemetry": {"consent": "no"}})
        c = self.check("alerts")
        self.assertEqual(c["status"], "warn")
        self.assertIn("notify test", c["fix"])

    def test_a_recent_failure_on_a_channel_is_a_warning_with_its_error_type(self):
        (self.state / "notify_status.json").write_text(json.dumps(
            {"webhook": {"at": (NOW - timedelta(minutes=20)).isoformat(timespec="seconds"), "ok": False,
                         "error": "URLError"}}))
        c = self.check("alerts")
        self.assertEqual(c["status"], "warn")
        self.assertIn("FAILED", c["detail"])
        self.assertIn("URLError", c["detail"])
        self.assertIn("notify test", c["fix"])

    def test_a_channel_never_used_is_ok_but_says_so(self):
        (self.state / "notify_status.json").unlink()
        c = self.check("alerts")
        self.assertEqual(c["status"], "ok")
        self.assertIn("no delivery recorded yet", c["detail"])

    def test_send_test_sends_one_message_and_reports_the_result(self):
        from arx import notify
        sent = []
        with mock.patch.object(notify, "send", lambda text, cfg=None, **k: sent.append(text) or {"webhook": "ok"}):
            c = self.check("alerts", send_test=True)
        self.assertEqual(len(sent), 1)
        self.assertIn("test message", c["detail"])
        self.assertEqual(c["status"], "ok")

    def test_a_test_message_that_does_not_arrive_is_a_warning(self):
        from arx import notify
        with mock.patch.object(notify, "send", lambda text, cfg=None, **k: {"webhook": "error: URLError"}):
            self.assertEqual(self.check("alerts", send_test=True)["status"], "warn")

    def test_without_the_option_nothing_is_sent(self):
        from arx import notify
        with mock.patch.object(notify, "send", side_effect=AssertionError("no debe enviar nada")):
            self.check("alerts")


class NotifyRecordsItsResultsTests(unittest.TestCase):
    def setUp(self):
        _isolate(self)
        from arx import notify
        self.n = notify

    def test_each_delivery_leaves_ok_or_the_error_type_and_never_its_text(self):
        import urllib.error
        cfg = {"notify": {"webhook_url": "https://hooks.example/SECRET-TOKEN"}}

        def boom(url, body, timeout=15):
            raise urllib.error.URLError("failed to reach https://hooks.example/SECRET-TOKEN")
        self.n.send("hola", cfg, post=boom)
        r = self.n.last_results()["webhook"]
        self.assertFalse(r["ok"])
        self.assertEqual(r["error"], "URLError")
        self.assertNotIn("SECRET-TOKEN", json.dumps(self.n.last_results()))
        self.n.send("hola", cfg, post=lambda url, body, timeout=15: {})
        self.assertTrue(self.n.last_results()["webhook"]["ok"])
        self.assertNotIn("error", self.n.last_results()["webhook"])

    def test_not_being_able_to_write_the_record_never_breaks_a_delivery(self):
        cfg = {"notify": {"webhook_url": "https://hooks.example/x"}}
        with mock.patch.object(self.n.config, "write_json", side_effect=OSError("disk full")):
            self.assertEqual(self.n.send("hola", cfg, post=lambda url, body, timeout=15: {}), {"webhook": "ok"})

    def test_without_a_record_there_is_nothing(self):
        self.assertEqual(self.n.last_results(), {})


class TelemetryTests(Host):
    def test_not_joined_and_not_asked_are_fine_and_say_so(self):
        self.assertIn("nothing leaves this host", self.check("telemetry")["detail"])
        self.config.save_config({"providers": {"openai": "m"}, "notify": {"webhook_url": "https://hooks.example/x"}})
        self.assertIn("not asked yet", self.check("telemetry")["detail"])

    def test_joined_shows_the_last_report_and_a_failed_one_is_a_warning(self):
        from arx import telemetry
        self.config.save_config({"providers": {"openai": "m"}, "fallback_order": ["openai"],
                                 "notify": {"webhook_url": "https://hooks.example/x"}, "telemetry": {"consent": "yes"}})
        self.config.write_json(telemetry._state_path(), {"since": NOW.timestamp() - 9 * 86400,
                                                          "last_sent": NOW.timestamp() - 3600, "last_result": "ok"})
        with mock.patch.object(self.doc.time, "time", lambda: NOW.timestamp()):
            c = self.check("telemetry")
        self.assertEqual(c["status"], "ok")
        self.assertIn("last report 1 h ago", c["detail"])
        self.config.write_json(telemetry._state_path(), {"since": 1, "last_result": "error: URLError"})
        self.assertEqual(self.check("telemetry")["status"], "warn")

    def test_network_checks_the_collectors_healthz_and_only_with_the_option(self):
        urls = []

        class Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_open(req, timeout=5):
            urls.append(req.full_url)
            return Resp()
        with mock.patch.object(self.doc.urllib.request, "urlopen", fake_open):
            self.check("telemetry")
            self.assertEqual(urls, [])
            c = self.check("telemetry", network=True)
        self.assertEqual(urls, ["https://telemetry.adsyslabs.com/healthz"])
        self.assertEqual(c["status"], "ok")

    def test_an_unreachable_collector_is_a_warning_not_a_failure(self):
        import urllib.error
        with mock.patch.object(self.doc.urllib.request, "urlopen", side_effect=urllib.error.URLError("down")):
            c = self.check("telemetry", network=True)
        self.assertEqual(c["status"], "warn")
        self.assertIn("works without the collector", c["fix"])


class ImmutableAuditTests(Host):
    """W9: con -e 2 nada cambia las reglas hasta reiniciar; el fichero de Arx las trae en el arranque."""

    def test_locked_rules_with_the_file_are_a_warning_that_says_when(self):
        from arx.modules import sensors
        self.answers["auditctl -l"] = (0, "-w /etc/passwd -p wa -k other\n")
        path = os.path.join(self.d, "50-arx.rules")
        open(path, "w").write("-c\n")
        with mock.patch.object(sensors, "audit_immutable", lambda: True), \
                mock.patch.object(sensors, "ARX_AUDIT_RULES", path):
            c = self.check("auditd")
        self.assertEqual(c["status"], "warn")
        self.assertIn("-e 2", c["detail"])
        self.assertIn("next boot", c["fix"])

    def test_locked_rules_without_the_file_fail_with_how_to_write_it(self):
        from arx.modules import sensors
        self.answers["auditctl -l"] = (0, "")
        with mock.patch.object(sensors, "audit_immutable", lambda: True), \
                mock.patch.object(sensors, "ARX_AUDIT_RULES", os.path.join(self.d, "none.rules")):
            c = self.check("auditd")
        self.assertEqual(c["status"], "fail")
        self.assertIn("arx service install", c["fix"])


class HardeningTests(Host):
    def test_a_low_score_warns_with_the_biggest_gain(self):
        self.hardening = {"score": 48, "max": 100, "checked": 24, "todo": [
            {"id": "ssh-password", "title": "SSH only with keys, no passwords", "gain": 9,
             "fix": "arx proposals apply ssh-no-password"}]}
        c = self.checks()["hardening"]
        self.assertEqual(c["status"], "warn")
        self.assertIn("48/100", c["detail"])
        self.assertIn("SSH only with keys", c["detail"])
        self.assertIn("arx proposals apply ssh-no-password", c["fix"])
        self.assertIn("arx proposals", c["fix"])

    def test_a_good_score_is_ok_and_still_says_what_is_left(self):
        self.hardening = {"score": 85, "max": 100, "checked": 24, "todo": [
            {"id": "arx-gate", "title": "the gate stops services running files from writable places", "gain": 3,
             "fix": "arx gate on  →  arx gate prevent"}]}
        c = self.checks()["hardening"]
        self.assertEqual(c["status"], "ok")
        self.assertIn("+3", c["detail"])


class MacTests(Host):
    """W9: SELinux y AppArmor siguen defendiendo, y la política no le niega nada a Arx."""

    def test_without_selinux_or_apparmor_it_is_fine(self):
        c = self.check("mac")
        self.assertEqual(c["status"], "ok")
        self.assertIn("neither SELinux nor AppArmor", c["detail"])

    def test_permissive_is_a_warning_with_the_command(self):
        self.selinux_mode[0] = "permissive"
        c = self.check("mac")
        self.assertEqual(c["status"], "warn")
        self.assertIn("setenforce 1", c["fix"])

    def test_enforcing_counts_the_denials_of_arx_itself(self):
        self.selinux_mode[0] = "enforcing"
        ctx = "system_u:system_r:unconfined_service_t:s0"
        other = "system_u:system_r:httpd_t:s0"
        with open(self.log, "a") as f:
            f.write("\ntype=AVC msg=audit(1.0:1): avc:  denied  { read } for pid=1 comm=\"python3.11\" "
                    f"scontext={ctx} tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0\n"
                    "type=AVC msg=audit(1.0:2): avc:  denied  { execute } for pid=2 comm=\"sh\" "
                    f"scontext={other} tcontext=system_u:object_r:tmp_t:s0 tclass=file permissive=0\n")
        with mock.patch.object(self.doc, "_service_context", lambda: ctx):
            c = self.check("mac")
        self.assertEqual(c["status"], "warn")
        self.assertIn("1 SELinux denial(s) for Arx itself", c["detail"])
        with mock.patch.object(self.doc, "_service_context", lambda: other.replace("httpd_t", "init_t")):
            self.assertIn("no SELinux denial for Arx", self.check("mac")["detail"])

    def test_apparmor_profiles_are_counted(self):
        self.aa[0] = {"/usr/sbin/cupsd": "enforce", "snap.x.y": "complain", "unix-chkpwd": "enforce"}
        self.assertIn("AppArmor: 2 profile(s) enforcing, 1 not", self.check("mac")["detail"])


class HostTests(Host):
    def test_a_nearly_full_disk_is_a_failure(self):
        self.free[0] = 10 * 1024 * 1024
        c = self.check("host")
        self.assertEqual(c["status"], "fail")
        self.assertIn("free some disk space", c["fix"])

    def test_a_clock_that_is_not_synchronized_is_a_warning(self):
        self.answers["timedatectl show -p NTPSynchronized --value"] = (0, "no\n")
        c = self.check("host")
        self.assertEqual(c["status"], "warn")
        self.assertIn("set-ntp", c["fix"])

    def test_no_nftables_is_a_failure_with_enforce_and_a_warning_without(self):
        self.answers.pop("nft list tables")
        self.assertEqual(self.check("host")["status"], "fail")
        self.guard.mode_seen = lambda: False
        self.assertEqual(self.check("host")["status"], "warn")

    def test_arx_table_missing_is_a_failure_with_enforce(self):
        self.answers["nft list tables"] = (0, "table inet filter\n")
        c = self.check("host")
        self.assertEqual(c["status"], "fail")
        self.assertIn("table is missing", c["detail"])

    def test_cgroup_v1_is_a_warning(self):
        self.doc.CGROUP2_MARK = os.path.join(self.d, "no-such-file")
        self.assertEqual(self.check("host")["status"], "warn")

    def test_the_kernel_is_shown(self):
        self.assertIn("6.8.0-test", self.check("host")["detail"])


class RobustnessTests(Host):
    def test_a_check_that_blows_up_is_a_warning_and_the_rest_still_run(self):
        def boom(ctx):
            raise RuntimeError("boom")
        broken = tuple((i, boom if i == "auditd" else f) for i, f in self.doc.CHECKS)
        with mock.patch.object(self.doc, "CHECKS", broken):
            result = {c["id"]: c for c in self.doc.run_checks()}
        self.assertEqual(result["auditd"]["status"], "warn")
        self.assertIn("RuntimeError", result["auditd"]["detail"])
        self.assertNotIn("boom", result["auditd"]["detail"])
        self.assertEqual(result["host"]["status"], "ok")
        self.assertEqual(len(result), len(IDS))

    def test_every_broken_thing_at_once_still_gives_twelve_lines_and_exit_two(self):
        self.answers.clear()
        self.which.clear()
        self.watch.clear()
        self.base = None
        self.free[0] = 0
        result = self.doc.run_checks()
        self.assertEqual([c["id"] for c in result], IDS)
        self.assertEqual(self.doc.exit_code(result), 2)
        self.assertNotIn("ok", {c["status"] for c in result if c["id"] in ("service", "auditd", "baseline", "host")})

    def test_a_failure_always_comes_with_a_fix(self):
        self.answers.clear()
        self.which.clear()
        self.watch.clear()
        self.base = None
        self.free[0] = 0
        for c in self.doc.run_checks():
            if c["status"] != "ok":
                self.assertTrue(c["fix"], c)


class CliTests(Host):
    def test_the_command_exists_with_its_options_and_returns_the_exit_code(self):
        from arx import cli
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(["doctor", "--json"])
        self.assertEqual(code, 0, buf.getvalue())
        self.assertEqual(json.loads(buf.getvalue())["summary"]["exit"], 0)
        args = cli.build_parser().parse_args(["doctor", "--model", "--send-test", "--network", "--json"])
        self.assertEqual((args.model, args.send_test, args.network, args.json), (True, True, True, True))

    def test_a_failure_gives_exit_two_from_the_cli(self):
        from arx import cli
        self.free[0] = 0
        with redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["doctor"]), 2)

    def test_it_is_fast_without_the_network(self):
        import time
        started = time.monotonic()
        self.doc.run_checks()
        self.assertLess(time.monotonic() - started, 5)


SECRET = "sk-live-ABCDEF0123456789abcdef"


class NothingSecretLeavesTests(Host):
    """HZ#M6-1/2: el error de un proveedor, o lo que dejó un informe fallido, puede llevar una clave o una URL con
    credenciales; doctor (y su --json, que se comparte) no las enseña."""

    def run_json(self, *flags):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.doc.run(as_json=True, **{f: True for f in flags})
        return buf.getvalue()

    def test_a_provider_error_with_a_secret_is_scrubbed_in_the_live_check(self):
        from arx import engine
        err = engine.ProviderError(f"openai: <urlopen error https://user:{SECRET}@api.example/v1 key={SECRET}>")
        with mock.patch.object(engine.Engine, "ask_json", side_effect=err):
            c = self.check("model", model=True)
            out = self.run_json("model")
        self.assertEqual(c["status"], "fail")
        self.assertNotIn(SECRET, json.dumps(c))
        self.assertNotIn(SECRET, out)

    def test_a_failed_telemetry_report_with_a_secret_is_scrubbed(self):
        from arx import telemetry
        self.config.save_config({"providers": {"openai": "m"}, "notify": {"webhook_url": "https://hooks.example/x"},
                                 "telemetry": {"consent": "yes"}})
        self.config.write_json(telemetry._state_path(), {"since": 1, "last_result": f"error: https://u:{SECRET}@c/x"})
        c = self.check("telemetry")
        self.assertEqual(c["status"], "warn")
        self.assertNotIn(SECRET, json.dumps(c))

    def test_whatever_a_check_says_is_scrubbed_on_the_way_out(self):
        """La última frontera: aunque una comprobación nueva se olvide, `_check` redacta detalle y arreglo."""
        c = self.doc._check("x", "warn", f"token {SECRET}", f"run with {SECRET}")
        self.assertNotIn(SECRET, json.dumps(c))

    def test_a_check_that_crashes_with_a_secret_in_its_message_does_not_show_it(self):
        def boom(ctx):
            raise RuntimeError(f"password={SECRET}")
        with mock.patch.object(self.doc, "CHECKS", (("version", boom),) + self.doc.CHECKS[1:]):
            out = self.run_json()
        self.assertNotIn(SECRET, out)


class EmptiedTableTests(Host):
    """HZ#M6-3: la tabla `inet arx` presente pero vaciada no es un host sano: faltan sus sets clave."""

    def test_the_table_without_its_key_sets_is_a_failure_with_enforce(self):
        self.answers["nft -t list sets"] = (0, "table inet arx {\n}\ntable inet filter {\n\tset blackhole {\n\t}\n}\n")
        c = self.check("host")
        self.assertEqual(c["status"], "fail")
        self.assertIn("emptied", c["detail"])
        self.assertTrue(c["fix"])

    def test_the_sets_of_another_table_do_not_count(self):
        self.answers["nft -t list sets"] = (0, "table inet arx {\n}\ntable inet filter {\n\tset block_ipv4 {\n\t}\n"
                                            "\tset block_ipv6 {\n\t}\n}\n")
        self.assertEqual(self.check("host")["status"], "fail")

    def test_without_enforce_it_is_a_warning(self):
        self.answers["nft -t list sets"] = (0, "table inet arx {\n}\n")
        self.guard.mode_seen = lambda: False
        self.assertEqual(self.check("host")["status"], "warn")

    def test_one_missing_key_set_is_enough(self):
        self.answers["nft -t list sets"] = (0, "table inet arx {\n\tset block_ipv4 {\n\t}\n}\n")
        c = self.check("host")
        self.assertEqual(c["status"], "fail")
        self.assertIn("block_ipv6", c["detail"])

    def test_the_sets_of_the_cut_are_wanted_once_a_service_is_cut(self):
        from arx.modules import profile
        self.answers["nft -t list sets"] = (0, "table inet arx {\n\tset block_ipv4 {\n\t}\n\tset block_ipv6 {\n\t}\n}\n")
        self.assertEqual(self.check("host")["status"], "ok")
        with mock.patch.object(profile, "enforced_now", lambda: {"/system.slice/shop.service": {}}):
            c = self.check("host")
        self.assertEqual(c["status"], "fail")
        self.assertIn("ok4, watched2", c["detail"])

    def test_not_being_able_to_list_the_sets_is_a_warning_never_ok(self):
        self.answers.pop("nft -t list sets")
        self.assertEqual(self.check("host")["status"], "warn")

    def test_a_healthy_table_is_still_ok(self):
        self.assertEqual(self.check("host")["status"], "ok")


class OutsideToolsTests(Host):
    """Revisión de sudopath: un programa que Arx usa y que solo está fuera de las carpetas del sistema (docker de
    snap, un sshd o un zfs compilados) no se ejecuta desde ahí, y doctor lo dice con lo que deja de hacer Arx."""

    def test_each_program_outside_is_one_line_with_what_arx_stops_doing(self):
        self.outside[:] = [("docker", "/snap/bin/docker", "the containers are not inspected"),
                           ("zfs", "/usr/local/sbin/zfs", "no recovery snapshots of ZFS")]
        host = self.check("host")
        self.assertEqual(host["status"], "warn")
        self.assertIn("docker is at /snap/bin/docker, outside the system folders", host["detail"])
        self.assertIn("(no recovery snapshots of ZFS)", host["detail"])
        self.assertIn("install docker from your distribution's packages", host["fix"])


class SystemEnvironmentTests(Host):
    def test_an_environment_file_others_can_write_and_a_usr_local_of_others_are_said(self):
        self.untrusted[:] = ["/etc/environment"]
        self.writers[:] = ["/usr/local/bin: g+w staff (ana)"]
        host = self.check("host")
        self.assertEqual(host["status"], "warn")
        self.assertIn("/etc/environment is not only root's", host["detail"])
        self.assertIn("others than root can write in /usr/local (/usr/local/bin: g+w staff (ana))", host["detail"])

    def test_a_link_of_root_in_etc_is_explained(self):
        """R4 (rev-sudopath4): un /etc hecho de enlaces de root (NixOS): se dice lo que es."""
        self.untrusted[:] = ["/etc/environment"]
        with mock.patch.object(runcmd, "root_link", lambda path: "/nix/store/abc-etc/environment"):
            host = self.check("host")
        self.assertEqual(host["status"], "warn")
        self.assertIn("/etc/environment is a link (to /nix/store/abc-etc/environment)", host["detail"])
        self.assertIn("nothing to do if your /etc is made of links (NixOS)", host["fix"])

    def test_arx_from_pip_writable_by_others_is_said(self):
        """B1 (rev-sudopath3): con pip, el intérprete o el paquete de Arx que puede escribir otro serían root."""
        self.mine[:] = ["/usr/local/lib/python3.12/dist-packages: g+w staff (ana)"]
        host = self.check("host")
        self.assertEqual(host["status"], "fail")   # R3 (rev-sudopath4): quien pueda escribir ahí es root
        self.assertIn("others than root can write Arx's interpreter or package (/usr/local/lib/python3.12/dist-packages: "
                      "g+w staff (ana))", host["detail"])

    def test_arx_from_pip_is_in_the_list_with_what_arx_does_instead(self):
        effects = self.doc._tool_effects()
        self.assertIn("arx", effects)
        self.assertIn("python -m arx.cli", effects["arx"])


class OutsideToolsSearch(unittest.TestCase):
    def test_only_what_the_system_folders_lack_and_lives_elsewhere(self):
        import shutil as _sh
        from arx import runcmd
        from arx.modules import doctor
        d = tempfile.mkdtemp()
        self.addCleanup(_sh.rmtree, d, True)
        for name in ("docker", "nft"):
            path = os.path.join(d, name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(path, 0o755)
        system = {"nft"}   # nft está en el sistema: el de fuera no cuenta; docker solo está fuera
        with mock.patch.object(doctor, "OUTSIDE_PLACES", d), mock.patch.dict(os.environ, {"PATH": ""}), \
                mock.patch.object(runcmd, "tool", lambda name: f"/usr/sbin/{name}" if name in system else None):
            got = doctor.outside_tools()
        self.assertEqual([(n, w) for n, w, _e in got], [("docker", os.path.join(d, "docker"))])


class DeadlineTests(Host):
    """HZ#M6-4: doctor tiene un plazo total; lo que no contesta a tiempo sale ⚠ «sin respuesta», y las demás
    comprobaciones no esperan a la colgada."""

    def _hold_until_cleanup(self):
        """Lo que retiene a las comprobaciones, soltado al acabar; y esperadas antes de seguir: una que siguiera
        después escribiría en el directorio de estado de la prueba siguiente (carrera con su rmtree)."""
        import threading
        release = threading.Event()

        def join_checks():
            for t in threading.enumerate():
                if t.name.startswith("arx-doctor-") and t.is_alive():
                    t.join(10)
        self.addCleanup(join_checks)
        self.addCleanup(release.set)
        return release

    def test_a_check_that_hangs_is_a_warning_and_the_rest_are_not_delayed(self):
        import time
        release = self._hold_until_cleanup()

        def hangs(ctx):
            release.wait(30)
            return self.doc._check("auditd", "ok", "late")
        broken = tuple((i, hangs if i == "auditd" else f) for i, f in self.doc.CHECKS)
        with mock.patch.object(self.doc, "CHECKS", broken), mock.patch.object(self.doc, "BUDGET_S", 0.6), \
                mock.patch.object(self.doc, "STALL_S", 0.2), mock.patch.object(self.doc, "_host_busy", lambda: False):
            started = time.monotonic()
            result = {c["id"]: c for c in self.doc.run_checks()}
            took = time.monotonic() - started
        self.assertLess(took, 20.0)  # lejos de los 30 s de la colgada
        self.assertEqual(result["auditd"]["status"], "warn")
        self.assertIn("no answer", result["auditd"]["detail"])
        self.assertTrue(result["auditd"]["fix"])
        self.assertEqual(result["host"]["status"], "ok")  # no se quedó esperando a la colgada
        self.assertEqual([c["id"] for c in self.doc.run_checks()], IDS)

    def test_a_hung_subprocess_is_cut_at_the_deadline_not_after_its_own_timeout(self):
        import time
        release = self._hold_until_cleanup()
        self.answers.clear()
        real_run = self.doc._run

        def slow_run(argv, timeout=8):
            release.wait(30)
            return None
        with mock.patch.object(self.doc, "_run", slow_run), mock.patch.object(self.doc, "BUDGET_S", 0.6), \
                mock.patch.object(self.doc, "STALL_S", 0.2), mock.patch.object(self.doc, "_host_busy", lambda: False):
            started = time.monotonic()
            result = self.doc.run_checks()
        self.assertLess(time.monotonic() - started, 20.0)
        self.assertEqual(len(result), len(IDS))
        self.assertEqual(self.doc.exit_code(result) >= 1, True)
        self.assertIs(self.doc._run, real_run)

    def test_a_busy_host_gets_the_time_its_answers_need(self):
        def slow(ctx):
            import time
            time.sleep(1.5)
            return self.doc._check("auditd", "ok", "late but fine")
        some = tuple((i, slow if i == "auditd" else f) for i, f in self.doc.CHECKS)
        for busy, most, want in ((True, 25.0, "ok"), (True, 0.1, "warn"), (False, 25.0, "warn")):
            with mock.patch.object(self.doc, "CHECKS", some), mock.patch.object(self.doc, "BUDGET_S", 0.3), \
                    mock.patch.object(self.doc, "STALL_S", 0.2), mock.patch.object(self.doc, "BUSY_MAX_S", most), \
                    mock.patch.object(self.doc, "_host_busy", lambda busy=busy: busy):
                result = {c["id"]: c["status"] for c in self.doc.run_checks()}
            self.assertEqual(result["auditd"], want, (busy, most))

    def test_the_budget_grows_only_for_the_options_that_use_the_network(self):
        self.assertEqual(self.doc._budget(False, False, False), self.doc.BUDGET_S)
        self.assertGreater(self.doc._budget(True, False, False), self.doc.BUDGET_S)
        self.assertGreater(self.doc._budget(False, True, False), self.doc.BUDGET_S)
        self.assertGreater(self.doc._budget(False, False, True), self.doc.BUDGET_S)

    def test_a_normal_run_is_well_inside_the_default_budget(self):
        import time
        started = time.monotonic()
        self.doc.run_checks()
        self.assertLess(time.monotonic() - started, DEFAULT_BUDGET_S)
        self.assertEqual(DEFAULT_BUDGET_S, 4.5)


class HelpDocumentsTheTestScopeTests(unittest.TestCase):
    def test_help_and_manuals_say_that_doctor_creates_a_short_lived_scope(self):
        from arx import cli
        text = cli.build_parser().format_help() + [a for a in cli.build_parser()._subparsers._group_actions
                                                   ][0].choices["doctor"].format_help()
        self.assertIn("scope", text)
        root = os.path.join(os.path.dirname(__file__), "..")
        for name, word in (("docs/manual.md", "scope"), ("docs/manual.es.md", "scope")):
            text = open(os.path.join(root, name), encoding="utf-8").read()
            # la sección de doctor, por su título (los números cambian cuando el manual crece)
            section = re.search(r"\n###[^\n]*`arx doctor`[^\n]*\n(.*?)(?=\n##)", text, re.S)
            self.assertIsNotNone(section, name)
            self.assertIn(word, section.group(1), name)


if __name__ == "__main__":
    unittest.main()


class DpkgLockTests(unittest.TestCase):
    """`_dpkg_busy` con un cerrojo real: dpkg y apt lo toman con fcntl, no con flock."""

    def setUp(self):
        _isolate(self)
        from arx.modules import doctor
        self.doc = doctor
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.lock = os.path.join(tmp, "lock-frontend")
        open(self.lock, "w").close()
        p = mock.patch.object(doctor, "DPKG_LOCK", self.lock)
        p.start()
        self.addCleanup(p.stop)

    def test_free_busy_and_unknown(self):
        import subprocess
        self.assertIs(self.doc._dpkg_busy(), False)
        holder = subprocess.Popen([sys.executable, "-c", (
            "import fcntl, os, sys, time\nfd = os.open(sys.argv[1], os.O_RDWR)\nfcntl.lockf(fd, fcntl.LOCK_EX)\n"
            "print('held', flush=True)\ntime.sleep(30)"), self.lock], stdout=subprocess.PIPE, text=True)
        self.addCleanup(holder.kill)
        self.assertEqual(holder.stdout.readline().strip(), "held")
        self.assertIs(self.doc._dpkg_busy(), True)
        holder.kill()
        holder.wait()
        self.assertIs(self.doc._dpkg_busy(), False)
        os.unlink(self.lock)
        self.assertIsNone(self.doc._dpkg_busy())  # sin fichero no se puede saber
