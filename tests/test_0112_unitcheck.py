"""0.1.2 (arxid) · Qué puede llevar una unidad de Arx sin dejar de lanzar el programa de Arx: lo que puso Arx, y una lista
corta de directivas que no deciden qué código corre. Una prueba por familia.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import arxprog, dnsearly, gate, selfprotect, service, unitcheck  # noqa: E402

EXEC = "/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz"


class _Files(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        selfprotect.forget_identity()
        self.addCleanup(selfprotect.forget_identity)

    def put(self, name, text):
        p = os.path.join(self.d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        return p

    def said(self, body, unit="arx.service", text=None):
        """Lo que se dice de la unidad de Arx con ese drop-in."""
        text = text or {"arx.service": service.unit_text(EXEC, True), "arx-gate.service": gate.unit_text(EXEC),
                        "arx-dnsearly.service": dnsearly.unit_text(EXEC)}[unit]
        paths = [self.put(unit, text), self.put(f"{unit}.d/50-mine.conf", body)]
        got = unitcheck.foreign(paths, selfprotect._own_unit_texts(unit, paths),
                                lambda words: selfprotect._unit_command(words, unit))
        return [g.partition(" (")[0] for g in got]


class WhatArxPuts(_Files):
    def test_its_units_and_its_own_drop_ins(self):
        for unit, dropin in (("arx.service", selfprotect.DROPIN_TEXT), ("arx-gate.service", selfprotect.DROPIN_GATE_TEXT),
                             ("arx-dnsearly.service", selfprotect.DROPIN_DNS_TEXT)):
            self.assertEqual(self.said(dropin, unit), [], unit)
            self.assertEqual(self.said("", unit), [], unit)

    def test_what_one_unit_carries_is_not_right_in_another(self):
        own = {d for d in unitcheck.directives(gate.unit_text(EXEC))}
        only = [f"[{s}]\n{k}={v}\n" for s, k, v in own if unitcheck.decides_code(s, k, v)]
        self.assertTrue(only)
        self.assertTrue(any(self.said(line) for line in only))

    def test_its_order_with_another_program_is_not_its_own(self):
        for order in ("/usr/bin/env python3 /opt/arx.pyz guard", EXEC + " guard --enforce --x", "/bin/sh -c x"):
            self.assertEqual(self.said(f"[Service]\nExecStart=\nExecStart={order}\n"), ["ExecStart=", "ExecStart="], order)
        text = service.unit_text(EXEC).replace(f"ExecStart={EXEC} guard", "ExecStart=/opt/x guard")
        self.assertIn("ExecStart=", self.said("", text=text))


class WhatDoesNotDecideTheCode(_Files):
    def test_families(self):
        for family, lines in {
            "topes": "CPUQuota=50%\nMemoryMax=1G\nMemoryHigh=800M\nTasksMax=200\nIOWeight=50\nLimitNOFILE=4096\nOOMScoreAdjust=-500\n"
                     "StartupCPUWeight=10\nAllowedCPUs=0-1\nIPAccounting=yes",
            "prioridades": "Nice=5\nIOSchedulingClass=idle\nCPUSchedulingPolicy=batch\nNUMAPolicy=default",
            "orden": "After=docker.service\nWants=network-online.target\nBefore=nginx.service\nRequiresMountsFor=/srv\n"
                     "ConditionPathExists=/etc/x\nOnFailure=page@%n.service",
            "reinicios": "Restart=always\nRestartSec=5\nStartLimitBurst=3\nTimeoutStopSec=30\nWatchdogSec=60\nKillMode=mixed\n"
                         "RuntimeMaxSec=1d",
            "aislamiento": "ProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\nNoNewPrivileges=yes\nSystemCallFilter=@system-service\n"
                           "CapabilityBoundingSet=CAP_NET_ADMIN\nReadOnlyPaths=/srv\nInaccessiblePaths=/home\nUMask=0077\n"
                           "RestrictAddressFamilies=AF_INET\nUnsetEnvironment=LD_PRELOAD",
            "registro": "StandardOutput=journal\nSyslogIdentifier=arx\nLogRateLimitBurst=0",
            "texto": "Description=Arx de aquí\nDocumentation=https://intranet.example/arx",
        }.items():
            for section in ("Unit", "Service"):
                self.assertEqual(self.said(f"[{section}]\n{lines}\n"), [], family)

    def test_a_proxy_by_its_exact_name(self):
        self.assertEqual(self.said('[Service]\nEnvironment="HTTPS_PROXY=http://10.0.0.1:3128" "no_proxy=localhost,10.0.0.0/8"\n'
                                   "Environment=http_proxy=http://10.0.0.1:3128\n"), [])
        self.assertEqual(self.said("[Service]\nEnvironment=HTTPS_PROXYX=1\n"), ["Environment=HTTPS_PROXYX"])

    def test_an_empty_one_goes_back_to_the_default(self):
        self.assertEqual(self.said("[Service]\nEnvironment=\nUser=\n"), [])

    def test_a_drop_in_for_every_service(self):
        self.assertEqual(self.said("[Service]\nTimeoutStopFailureMode=abort\n"), [])      # Fedora: 10-timeout-abort.conf

    def test_what_is_not_for_systemd(self):
        self.assertEqual(self.said("[X-Mine]\nAnything=1\n[Service]\nX-Note=2\n# User=root\n; User=root\n"
                                   "[Install]\nWantedBy=multi-user.target\n"), [])


class WhatDecidesTheCode(_Files):
    """Una por familia: se dice cuál, y con ella el proceso de la unidad no es Arx."""

    def one(self, line, want=None, section="Service"):
        self.assertEqual(self.said(f"[{section}]\n{line}\n"), [want or line.split("=")[0] + "="], line)

    def test_the_order(self):
        for k in ("ExecStartPre", "ExecStartPost", "ExecCondition", "ExecReload", "ExecStop", "ExecStopPost", "ExecStart"):
            self.one(f"{k}=/usr/local/bin/x")

    def test_the_environment(self):
        for n in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP", "GLIBC_TUNABLES", "PATH", "BASH_ENV",
                  "ARX_X"):
            self.one(f"Environment={n}=1", f"Environment={n}")
        self.one('Environment="HTTP_PROXY=x" "LD_PRELOAD=/x.so"', "Environment=LD_PRELOAD")
        self.one("Environment='x", "Environment=?")                    # comillas sin cerrar: no se sabe

    def test_the_environment_from_elsewhere(self):
        self.one("EnvironmentFile=-/etc/default/arx")
        self.one("PassEnvironment=LD_PRELOAD")

    def test_files_put_over_others(self):
        for line in ("BindPaths=/opt/x:/usr/lib/arx", "BindReadOnlyPaths=/opt/x:/usr/lib/python3.12",
                     "TemporaryFileSystem=/usr/lib/arx", "ExtensionImages=/x.raw", "ExtensionDirectories=/x", "MountImages=/x.raw:/usr"):
            self.one(line)

    def test_another_root(self):
        for line in ("RootDirectory=/srv/r", "RootImage=/x.raw", "RootImageOptions=x", "MountAPIVFS=no", "WorkingDirectory=/x"):
            self.one(line)

    def test_another_account(self):
        for line in ("User=www-data", "Group=adm", "SupplementaryGroups=adm", "DynamicUser=yes", "PAMName=login",
                     "AmbientCapabilities=CAP_SYS_ADMIN", "PrivateUsers=yes"):
            self.one(line)

    def test_where_programs_are_looked_for(self):
        self.one("ExecSearchPath=/opt/bin")

    def test_what_it_receives_open(self):
        for line in ("OpenFile=/x:fd", "Sockets=x.socket", "StandardInput=file:/x", "FileDescriptorStoreMax=9"):
            self.one(line)

    def test_a_context_or_a_namespace_from_elsewhere(self):
        for line in ("SELinuxContext=x", "AppArmorProfile=x", "NetworkNamespacePath=/x", "Personality=x86", "SecureBits=noroot",
                     "JoinsNamespaceOf=x.service"):
            self.one(line)

    def test_one_nobody_knows(self):
        self.one("SomethingOfTomorrow=1")
        for line in ("NiceRoot=/x", "UMaskFile=/x", "DescriptionCommand=/x", "XNice=1"):       # el nombre, entero
            self.one(line)
        self.one("una línea sin igual", "a line systemd does not understand: una línea sin igual")

    def test_written_in_another_way(self):
        self.one("Environment = \\\n  LD_PRELOAD=/x.so", "Environment=LD_PRELOAD")
        self.one("Nice=5\\\\\nUser=x", "User=")
        self.one("Nice=5 \\\n# un comentario en medio\nUser=x\nUser=y", "User=")

    def test_a_file_that_cannot_be_read_or_too_many(self):
        self.assertEqual([x.partition(" (")[0] for x in unitcheck.foreign([os.path.join(self.d, "none")], [])], ["it cannot be read"])
        os.mkfifo(os.path.join(self.d, "fifo"))
        self.assertIsNone(unitcheck.read(os.path.join(self.d, "fifo")))
        big = self.put("big.conf", "#" * (unitcheck.FILE_MAX + 1))
        self.assertIsNone(unitcheck.read(big))
        ok = self.put("ok.conf", "[Service]\nNice=1\n")
        self.assertEqual(unitcheck.foreign([ok] * (unitcheck.FILES_MAX + 1), []), [f"more than {unitcheck.FILES_MAX} files"])


class WhatEveryServiceGets(_Files):
    """Los ajustes para todos los servicios o slices que también le quitan algo a Arx: se nombran, con su fichero."""

    def cuts(self, *files):
        paths = [self.put(name, "[Service]\n" + body) for name, body in files]
        return [c.replace(self.d, "") for c in unitcheck.takes_away(paths)]

    def test_what_takes_something_away(self):
        for line in ("IPAddressDeny=any", "SocketBindDeny=any", "RestrictAddressFamilies=AF_UNIX", "RestrictNamespaces=yes",
                     "RestrictNetworkInterfaces=lo", "RestrictFileSystems=ext4", "SystemCallFilter=~bpf",
                     "CapabilityBoundingSet=~CAP_BPF", "PrivateNetwork=yes", "PrivateTmp=true", "PrivateDevices=1",
                     "ProtectSystem=strict", "ProtectHome=tmpfs", "ProtectProc=invisible", "ProtectKernelModules=yes",
                     "ProtectKernelLogs=on", "ProtectControlGroups=yes", "ProtectClock=yes", "ProcSubset=pid",
                     "InaccessiblePaths=/var", "ReadOnlyPaths=/etc", "DevicePolicy=closed", "MemoryDenyWriteExecute=yes"):
            key = line.partition("=")[0]
            self.assertEqual(self.cuts(("service.d/x.conf", line + "\n")), [f"{key}= (/service.d/x.conf)"], line)

    def test_what_does_not(self):
        for line in ("TimeoutStopFailureMode=abort", "NoNewPrivileges=yes", "ProtectHostname=yes", "LockPersonality=yes",
                     "MemoryMax=1G", "ReadWritePaths=/srv", "IPAddressAllow=10.0.0.0/8", "IPAddressDeny",
                     # las que pone el arranque de un contenedor de sistema
                     "ProcSubset=all", "ProtectProc=default", "ProtectControlGroups=no", "PrivateNetwork=No",
                     "ProtectKernelTunables=false", "CapabilityBoundingSet=~", "DevicePolicy=auto", "IPAddressDeny=",
                     "SystemCallArchitectures=native"):
            self.assertEqual(self.cuts(("service.d/x.conf", line + "\n")), [], line)

    def test_the_last_one_decides_and_its_own_are_for_whoever_puts_them_back(self):
        deny, undo = "IPAddressDeny=any\n", "IPAddressDeny=\n"
        self.assertEqual(self.cuts(("service.d/10.conf", deny), ("service.d/20.conf", undo)), [])
        self.assertEqual(self.cuts(("service.d/10.conf", undo), ("service.d/20.conf", deny)),
                         ["IPAddressDeny= (/service.d/20.conf)"])
        self.assertEqual(self.cuts(("arx.service.d/x.conf", deny), ("arx-.service.d/x.conf", deny)), [])
        self.assertEqual(self.cuts(("service.d/10.conf", deny), ("arx.service.d/x.conf", undo)), [])
        self.assertEqual(unitcheck.takes_away([os.path.join(self.d, "none.conf")]), [])

    def test_one_alert_with_the_units_it_reaches(self):
        both, root = (self.put("service.d/x.conf", "[Service]\nIPAddressDeny=any\n"),
                      self.put("-.slice.d/x.conf", "[Slice]\nDeviceAllow=/dev/null r\n"))
        shown = {"arx.service": both, "arx-gate.service": both, "-.slice": root}
        with mock.patch.object(selfprotect, "_identity_units", lambda: ("arx.service", "arx-gate.service")), \
                mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: {"DropInPaths": shown.get(unit, "")}):
            got, = selfprotect.unit_cuts()
            self.assertEqual((got["sev"], got["kind"]), ("high", "self_tamper"))
            for what in ("-.slice, arx-gate.service, arx.service", f"DeviceAllow= ({root}); IPAddressDeny= ({both})"):
                self.assertIn(what, got["detail"])
            again, = selfprotect.unit_cuts()
            self.assertEqual(again["fp_key"], got["fp_key"])
            shown.pop("-.slice")
            self.assertNotEqual(selfprotect.unit_cuts()[0]["fp_key"], got["fp_key"])
            shown.clear()
            self.assertEqual(selfprotect.unit_cuts(), [])

    def test_the_guard_looks_in_every_sweep(self):
        for inside, want in ((True, ["cut"]), (False, [])):
            with mock.patch.object(selfprotect, "unit_cuts", lambda: ["cut"]), \
                    mock.patch.object(selfprotect, "_in_guard_unit", lambda inside=inside: inside), \
                    mock.patch.object(selfprotect, "ask_gate", lambda *a, **kw: None), \
                    mock.patch.object(selfprotect, "gate_restart_findings", lambda st: []), \
                    mock.patch.object(selfprotect, "gate_health_findings", lambda st: []), \
                    mock.patch.object(selfprotect, "relay_findings", lambda: []), \
                    mock.patch.object(selfprotect, "guardian_hold_sets", lambda st: None), \
                    mock.patch.object(selfprotect, "self_identity_findings", lambda: []):
                self.assertEqual([f for f in selfprotect.keep_dropin({}) if f == "cut"], want)


class TheUnitOfAProcess(_Files):
    """selfprotect: con la unidad cambiada, su proceso no es Arx; el que ya estaba comprobado antes, sí."""

    def refusal(self, body, registered=False):
        paths = [self.put("arx.service", service.unit_text(EXEC)), self.put("arx.service.d/x.conf", body)]
        shown = {"FragmentPath": paths[0], "DropInPaths": paths[1]}
        with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props: shown), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: None), \
                mock.patch.object(selfprotect, "registered_as", lambda pid, role: registered):
            return selfprotect._refusal(500, "arx.service")

    def test_it_says_which(self):
        self.assertIsNone(self.refusal("[Service]\nEnvironment=https_proxy=http://10.0.0.1:3128\n"))
        got = self.refusal("[Service]\nEnvironment=LD_AUDIT=/x.so\n")
        self.assertTrue(got.startswith("unit: Environment=LD_AUDIT (") and got.endswith("x.conf)"), got)
        self.assertIsNone(self.refusal("[Service]\nEnvironment=LD_AUDIT=/x.so\n", registered=True))

    def test_the_files_are_read_again_only_if_they_change(self):
        reads = []
        real = unitcheck.read
        with mock.patch.object(unitcheck, "read", lambda p: reads.append(p) or real(p)):
            self.refusal("[Service]\nNice=1\n")
            first = len(reads)
            p = os.path.join(self.d, "arx.service")
            shown = {"FragmentPath": p, "DropInPaths": ""}
            with mock.patch.object(selfprotect.statsig, "settling_at", lambda path: ("same",)):
                selfprotect._read_unit_code("arx.service", shown)
                at = len(reads)
                selfprotect._read_unit_code("arx.service", shown)
                self.assertEqual(len(reads), at)
        self.assertGreater(first, 0)

    def test_the_gate_uses_what_its_thread_read(self):
        with mock.patch.dict(selfprotect._unit_cache, {"on": True}), \
                mock.patch.object(arxprog, "why_not", lambda pid, defer=False, strict=False: None), \
                mock.patch.object(selfprotect, "registered_as", lambda pid, role: False):
            for shown, want in (({}, arxprog.PENDING), ({"_code": []}, None), ({"_code": ["User= (x)"]}, "unit: User= (x)")):
                with mock.patch.object(selfprotect, "_systemd_show", lambda unit, props, shown=shown: shown):
                    self.assertEqual(selfprotect._refusal(500, "arx.service"), want)


if __name__ == "__main__":
    unittest.main()
