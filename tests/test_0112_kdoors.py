"""0.1.2 · kdoors: los módulos que se cargan a demanda. La versión del núcleo EN MARCHA frente a la que arregla cada
distribución (con sus parches retroportados), la propuesta de no cargar un módulo que aquí no se usa, su vuelta atrás, y
quién hizo cargar uno que en este servidor no se había cargado nunca.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cli, kinds  # noqa: E402
from arx.modules import (execcaps, hardening, integrity, intrusion, kdoors, modguard, proposals,  # noqa: E402
                         response, sensors)

COPY, ESP, RXRPC, FRAG, ALG = ("CVE-2026-31431", "CVE-2026-43284", "CVE-2026-43500", "CVE-2026-46300",
                               "CVE-2025-39964")
REL = "6.12.57+deb13-amd64"


def kernel(release, build="", signature="", os_id=""):
    return kdoors.parse_kernel(release, build, signature, os_id)


def debian(ver):
    return kernel("x", f"#1 SMP PREEMPT_DYNAMIC Debian {ver} (2026-01-01)", "", "debian")


def ubuntu(ver, flavour="generic"):
    return kernel("x", "", f"Ubuntu {ver}-{flavour} 6.8.12", "ubuntu")


class Backports(unittest.TestCase):
    """La tabla es de verdad: si se rehace con datos distintos, estos casos siguen siendo ciertos."""

    def check(self, cases):
        for k, cve, want in cases:
            with self.subTest(k=k, cve=cve):
                self.assertEqual(kdoors.fixed_in(cve, k), want)

    def test_debian_by_branch(self):
        self.check([(debian("6.12.57-1"), COPY, "6.12.85-1"), (debian("6.12.85-1"), COPY, None),
                    (debian("6.1.170-1"), COPY, None), (debian("6.1.170-1"), ESP, "6.1.170-3"),   # la misma, sin -3
                    (debian("6.1.164-1"), COPY, "6.1.170-1"),
                    (debian("6.12.85-1~bpo12+1"), COPY, None),            # de backports: lleva el mismo parche
                    (debian("6.17.8-1"), COPY, "6.19.12-1"),              # una rama que se dejó sin arreglar
                    (debian("7.3.9-1"), COPY, None), (debian("4.19.316-1"), COPY, None)])

    def test_ubuntu_by_base_and_flavour(self):
        self.check([(ubuntu("6.8.0-88.89"), COPY, "6.8.0-117.117"), (ubuntu("6.8.0-117.117"), COPY, None),
                    (ubuntu("6.8.0-117.117"), ESP, "6.8.0-124.124"), (ubuntu("6.8.0-124.124~22.04.1"), ESP, None),
                    (ubuntu("6.8.0-1054.57", "aws"), COPY, "6.8.0-1055.58"), (ubuntu("6.8.0-1055.58", "aws"), COPY, None),
                    (ubuntu("6.14.0-37.37~24.04.1"), COPY, "6.17.0-29.29"),   # un HWE retirado, entre dos con arreglo
                    (ubuntu("6.8.0-1.1", "nvidia"), COPY, None)])         # una variante que no está: no se afirma

    def test_enterprise_linux_by_minor(self):
        rhel = lambda v: kernel(v + ".x86_64", os_id="rhel")   # noqa: E731
        rocky = lambda v: kernel(v + ".x86_64", os_id="rocky")   # noqa: E731
        alma = lambda v: kernel(v + ".x86_64", os_id="almalinux")   # noqa: E731
        latest = "la última versión menor de Rocky Linux 9"
        self.check([(rhel("5.14.0-611.49.2.el9_7"), COPY, "5.14.0-611.54.1.el9_7"),
                    (alma("5.14.0-611.49.2.el9_7"), COPY, None),          # AlmaLinux lo arregló antes, con su número
                    (rocky("5.14.0-687.10.1.el9_8.0.1"), FRAG, None),
                    (rocky("5.14.0-570.112.1.el9_6"), COPY, None),        # la rama larga de 9.6 tiene el suyo
                    (rhel("5.14.0-503.40.1.el9_5"), COPY, "5.14.0-570.112.1.el9_6"),
                    (rocky("5.14.0-503.40.1.el9_5"), COPY, latest),       # Rocky no publica el de Red Hat para 9.6
                    (rocky("5.14.0-611.55.1.el9_7"), FRAG, "5.14.0-687.10.1.el9_8"),
                    (alma("5.14.0-570.12.1.el9_6"), ALG, "5.14.0-687.50.1.el9_8"),   # afectada: Red Hat arregló su 9.6
                    (rocky("5.14.0-611.5.1.el9_7"), RXRPC, None),         # RHEL no lo trae
                    (rocky("5.14.0-900.1.1.el9_12"), COPY, None)])

    def test_closed_or_not_known(self):
        """Que ya lleva el arreglo, o que no le afecta, no es lo mismo que no saberlo."""
        rocky = kernel("5.14.0-611.5.1.el9_7.x86_64", os_id="rocky")
        for k, cve, want in ((debian("6.12.85-1"), COPY, kdoors.CLOSED), (debian("7.3.9-1"), COPY, kdoors.CLOSED),
                             (debian("4.19.316-1"), COPY, kdoors.UNKNOWN), (debian("6.12.57-1"), COPY, kdoors.OPEN),
                             (ubuntu("4.4.0-276.310"), COPY, kdoors.CLOSED), (rocky, RXRPC, kdoors.CLOSED),
                             (ubuntu("6.8.0-1.1", "nvidia"), COPY, kdoors.UNKNOWN), (None, COPY, kdoors.UNKNOWN),
                             (kernel("5.14.0-900.1.1.el9_12.x86_64", os_id="rocky"), COPY, kdoors.CLOSED)):
            with self.subTest(k=k, cve=cve):
                self.assertEqual(kdoors.judged(cve, k)[0], want)

    def test_a_branch_between_two(self):
        """Lo que se dice de una rama sin versión propia sale de sus dos vecinas: las dos con arreglo, o nada."""
        fixed = {"X": {"ubuntu": {"5.15.0": {"generic": "10.10"}, "6.8.0": {"generic": "20.20"}},
                       "debian": {"6.1": "6.1.10-1", "6.12": "6.12.10-1"},
                       "el": {"9": {"4": "5.14.0-427.9.1", "8": "5.14.0-687.9.1"}}}}
        spared = {"X": {"ubuntu": {"5.4.0": ("generic",), "6.5.0": ("aws",), "6.11.0": ("generic",)},
                        "debian": {"6.10": ()}, "el": {"8": ()}}}
        rhel = lambda v: kernel(v + ".x86_64", os_id="rhel")   # noqa: E731
        with mock.patch.object(kdoors, "FIXED", fixed), mock.patch.object(kdoors, "UNAFFECTED", spared):
            for k, want in ((ubuntu("6.2.0-1.1"), (kdoors.OPEN, "6.8.0-20.20")),       # la de otra variante no cuenta
                            (ubuntu("5.8.0-1.1"), (kdoors.UNKNOWN, None)),             # a la de antes no le afecta
                            (ubuntu("6.9.0-1.1"), (kdoors.UNKNOWN, None)),             # a la siguiente, tampoco
                            (ubuntu("6.11.0-1.1"), (kdoors.CLOSED, None)), (ubuntu("5.4.0-9.9"), (kdoors.CLOSED, None)),
                            (ubuntu("6.14.0-1.1"), (kdoors.UNKNOWN, None)), (ubuntu("4.4.0-1.1"), (kdoors.UNKNOWN, None)),
                            (debian("6.6.1-1"), (kdoors.UNKNOWN, None)), (debian("6.11.1-1"), (kdoors.UNKNOWN, None)),
                            (debian("6.10.1-1"), (kdoors.CLOSED, None)), (debian("5.10.1-1"), (kdoors.UNKNOWN, None)),
                            (rhel("5.14.0-503.1.1.el9_5"), (kdoors.OPEN, "5.14.0-687.9.1.el9_8")),
                            (rhel("5.14.0-70.1.1.el9_0"), (kdoors.UNKNOWN, None)),     # ninguna de antes la arregló
                            (rhel("4.18.0-553.1.1.el8_10"), (kdoors.CLOSED, None)),
                            (rhel("6.12.0-55.1.1.el10_0"), (kdoors.UNKNOWN, None))):
                with self.subTest(k=k):
                    self.assertEqual(kdoors.judged("X", k), want)

    def test_what_is_not_known_is_not_claimed(self):
        for args in (("6.8.12-9-pve", "#1 SMP PREEMPT_DYNAMIC PMX 6.8.12-9 (x)", "", "debian"),
                     ("6.12.57", "#1 SMP mia", "", "debian"), ("5.14.0-650.el9.x86_64", "", "", "centos"),
                     ("6.1.150-1.amzn2023.x86_64", "", "", "amzn"), ("5.14.0-611.5.1.el9_7.x86_64", "", "", "ol"),
                     ("6.12.57+deb13-amd64", "#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (x)", "", "kali"),
                     ("6.8.0-1054-aws-fips", "", "Ubuntu 6.8.0-1054.57-aws-fips 6.8.12", "ubuntu"),
                     ("5.15.0-1090-intel-iotg", "", "Ubuntu 5.15.0-1090.96-intel-iotg 5.15.1", "ubuntu"),
                     ("", "", "", "")):
            self.assertIsNone(kernel(*args), args)
        self.assertEqual(kernel("x", "", "Ubuntu 6.8.0-1054.57+1-aws-64k 6.8.12", "ubuntu"), None)
        self.assertEqual(kernel("x", "", "Ubuntu 6.8.0-1054.57-aws-64k 6.8.12", "ubuntu").sub, "aws")
        self.assertIsNone(kdoors.fixed_in(COPY, None))
        self.assertIsNone(kdoors.fixed_in("CVE-2000-1", debian("6.12.57-1")))

    def test_the_table_covers_every_door(self):
        for did, door in kdoors.DOORS.items():
            for cve in door.cves:
                self.assertTrue({"debian", "ubuntu"} <= set(kdoors.FIXED[cve]), (did, cve))
            self.assertTrue(set(door.covers) <= set(kdoors.DOORS), did)


class Host(unittest.TestCase):
    """Un servidor de mentira: su núcleo, sus módulos y su configuración de modprobe."""

    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = str(self.d / "s")
        os.environ["ARX_CONFIG_DIR"] = str(self.d / "c")
        self.mods = self.d / "lib" / REL
        self.conf = self.d / "etc" / "modprobe.d"
        for p in (self.mods, self.conf, self.d / "sys", self.d / "live", self.d / "proc", self.d / "vendor"):
            p.mkdir(parents=True)
        self.dep("crypto/af_alg", "crypto/algif_aead", "crypto/algif_hash", "crypto/algif_rng", "crypto/algif_skcipher",
                 "net/ipv4/esp4", "net/ipv6/esp6", "net/rxrpc/rxrpc", "net/bridge/netfilter/ebt_snat", "net/rds/rds",
                 "net/netfilter/nft_ct", "fs/overlayfs/overlay")
        (self.mods / "modules.builtin").write_text("kernel/crypto/aes.ko\n")
        (self.mods / "modules.alias").write_text(
            "# Aliases extracted from modules themselves.\nalias net-pf-21 rds\nalias net-pf-33 rxrpc\n"
            "alias net-pf-38 af_alg\nalias xfrm-type-2-50 esp4\nalias pci:v00008086d*sv*sd*bc*sc*i* e1000\n"
            "alias crypto-aes-* aes_generic\nalias nft-expr-ct nft_ct\nalias fs-overlay overlay\n")
        self.known, self.kernel, self.recs, self.takes = set(), "6.12.57-1", [], True
        self.systemd, self.real = 257, kdoors.DOORS
        uname = mock.Mock(release=REL)
        self.sysctl = {}
        for p in (mock.patch.object(kdoors, "MODULES_DIR", str(self.d / "lib")),
                  mock.patch.object(kdoors, "SYS_MODULE", str(self.d / "sys")),
                  mock.patch.object(kdoors, "LIVEPATCH", str(self.d / "live")),
                  mock.patch.object(kdoors, "DROPIN", str(self.conf / "arx-modblock.conf")),
                  mock.patch.object(kdoors, "MODPROBE_DIRS", (str(self.conf), str(self.d / "vendor"))),
                  mock.patch.object(kdoors, "PROC", str(self.d / "proc")),
                  mock.patch.object(kdoors, "CRYPTTAB", str(self.d / "crypttab")),
                  mock.patch.object(kdoors, "DM_UUIDS", str(self.d / "dm-*")),
                  mock.patch.object(execcaps, "systemd_version", lambda: self.systemd),
                  mock.patch.object(kdoors, "DOORS", {k: v._replace(users=()) for k, v in kdoors.DOORS.items()}),
                  mock.patch.object(kdoors.os, "uname", lambda: uname),
                  mock.patch.object(kdoors, "running", lambda: None if kdoors.live_patched() else debian(self.kernel)),
                  mock.patch.object(kdoors, "_known", lambda: set(self.known)),
                  mock.patch.object(kdoors.runcmd, "run", self.modprobe),
                  mock.patch.object(hardening, "sysctl", lambda k: self.sysctl.get(k)),
                  mock.patch.object(response, "record", self.recs.append)):
            p.start()
            self.addCleanup(p.stop)
        kdoors._files.clear(), kdoors._aliases.clear(), kdoors._told.clear(), kdoors._late.clear()
        self.addCleanup(lambda: (kdoors._files.clear(), kdoors._aliases.clear(), kdoors._told.clear(),
                                 kdoors._late.clear()))

    def dep(self, *names):
        (self.mods / "modules.dep").write_text("".join(f"kernel/{n}.ko.xz:\n" for n in names))

    def modprobe(self, argv, **_kw):
        """`modprobe -n -v`: lo que dice la configuración que hay en el disco."""
        self.assertEqual(argv[:3], ["modprobe", "-n", "-v"])
        text = "".join(p.read_text() for p in self.conf.glob("*.conf")) if self.takes else ""
        hit = f"install {argv[3]} /bin/false" in text
        return subprocess.CompletedProcess(argv, 0, "install /bin/false \n" if hit else f"insmod {argv[3]}.ko\n", "")

    def load(self, name):
        (self.d / "sys" / name).mkdir()
        (self.d / "sys" / name / "initstate").write_text("live\n")

    def ids(self):
        return [p["id"] for p in kdoors.proposals()]

    def one(self, did):
        return next(p for p in kdoors.proposals() if p["id"] == "modblock:" + did)


class Proposal(Host):
    def test_only_the_doors_this_kernel_has_open(self):
        self.assertEqual(self.ids(), ["modblock:algif-aead", "modblock:esp", "modblock:rxrpc", "modblock:ebt-snat"])
        self.kernel = "6.12.86-1"
        self.assertEqual(self.ids(), ["modblock:esp", "modblock:ebt-snat"])     # quedan los de después
        self.kernel = "6.12.120-1"
        self.assertEqual(self.ids(), [])

    def test_one_door_covers_another(self):
        self.kernel = "6.12.48-1"                                               # sin ninguno de los dos de AF_ALG
        self.assertIn("modblock:af-alg", self.ids())
        self.assertNotIn("modblock:algif-aead", self.ids())

    def test_the_preview(self):
        p = self.one("esp")
        self.assertIn("CVE-2026-43284, CVE-2026-46300", p["why"])
        self.assertIn("6.12.90-1", p["why"])
        text = "\n".join(p["notes"])
        for words in ("install <module> /bin/false", "esp4, esp6", "strongSwan", "actualización del núcleo",
                      "arx undo modblock:esp"):
            self.assertIn(words, text)
        self.assertIsNone(p["blocked"])

    def test_nothing_with_a_live_patch(self):
        (self.d / "live" / "livepatch_x").mkdir()
        self.assertEqual(self.ids(), [])
        self.assertIsNone(kdoors.score_item())

    def test_a_module_this_kernel_does_not_bring(self):
        self.dep("net/rds/rds")
        self.assertEqual(self.ids(), [])

    def test_no_user_namespaces_no_door(self):
        for key in ("user.max_user_namespaces", "kernel.unprivileged_userns_clone"):
            self.sysctl = {key: "0"}
            self.assertEqual(self.ids(), ["modblock:algif-aead", "modblock:rxrpc"])

    def test_closed_already_by_the_operator_or_the_distribution(self):
        (self.d / "vendor" / "disable.conf").write_text("install algif_aead /bin/false\nblacklist rxrpc\n")
        (self.conf / "ipsec.conf").write_text("install esp4 /bin/false\n")
        self.assertEqual(self.ids(), ["modblock:esp", "modblock:ebt-snat"])     # esp6 sigue abierto
        (self.conf / "ipsec.conf").write_text("install esp4 /bin/false\ninstall esp6 /usr/bin/true\n")
        (self.conf / "eb.conf").write_text("blacklist ebt_snat\n")
        self.assertEqual(self.ids(), ["modblock:ebt-snat"])                     # se pide por su nombre: no lo para
        (self.conf / "disable.conf").write_text("# el de /etc tapa al de la distribución\n")
        self.assertIn("modblock:rxrpc", self.ids())

    def test_what_is_used_is_not_closed(self):
        self.load("esp4")
        self.known = {"rxrpc"}
        self.assertIn("esp4 está cargado ahora", self.one("esp")["blocked"])
        self.assertIn("ya se cargó antes", self.one("rxrpc")["blocked"])
        (self.d / "charon").write_text("")
        with mock.patch.dict(kdoors.DOORS, {"algif-aead": kdoors.DOORS["algif-aead"]._replace(
                users=(str(self.d / "char*"),))}):
            self.assertIn("charon está instalado", self.one("algif-aead")["blocked"])
        for did in ("esp", "rxrpc"):
            self.assertIn("no aplicad", kdoors.apply("modblock:" + did))
        self.assertFalse(os.path.exists(kdoors.DROPIN))

    def test_what_uses_the_kernels_cryptography(self):
        self.kernel = "6.12.48-1"
        why = lambda: self.one("af-alg")["blocked"]   # noqa: E731
        self.assertIsNone(why())
        self.systemd = 249
        self.assertIn("systemd 249", why())
        for self.systemd in (250, None):
            self.assertIsNone(why())
        self.sysctl["crypto.fips_enabled"] = "1"
        self.assertIn("modo FIPS", why())
        self.sysctl.clear()
        (self.d / "proc" / "cmdline").write_text("root=/dev/sda1 ro fips=1\n")
        self.assertIn("modo FIPS", why())
        (self.d / "proc" / "cmdline").write_text("root=/dev/sda1 ro nofips=1\n")
        tab = self.d / "crypttab"
        tab.write_text("# win /dev/sdc none bitlk\n#win /dev/sdc none bitlk\nroot UUID=1 none luks,discard\nswap /dev/sdb /dev/urandom swap\n")
        self.assertIsNone(why())
        for option in ("tcrypt-veracrypt,noauto", "noauto,tcrypt", "bitlk"):
            tab.write_text(f"win /dev/sdc none {option}\n")
            self.assertIn("BitLocker", why())
        tab.unlink()
        (self.d / "dm-0").write_text("CRYPT-LUKS2-0123-root\n")
        self.assertIsNone(why())
        (self.d / "dm-1").write_text("CRYPT-BITLK-0123-win\n")
        self.assertIn("BitLocker", why())
        self.assertIsNone(self.one("rxrpc")["blocked"])                       # solo pesa en la puerta que lo usa

    def test_the_vpns_and_plugins_that_are_not_a_service(self):
        import fnmatch
        for did, path in (("esp", "/usr/lib/NetworkManager/VPN/nm-strongswan-service.name"),
                          ("esp", "/usr/lib/NetworkManager/VPN/nm-libreswan-service.name"),
                          ("esp", "/usr/lib/NetworkManager/VPN/nm-l2tp-service.name"),
                          ("esp", "/usr/lib/ipsec/charon-nm"), ("esp", "/usr/libexec/strongswan/charon-nm"),
                          ("af-alg", "/usr/lib/ipsec/plugins/libstrongswan-af-alg.so"),
                          ("algif-aead", "/usr/lib64/strongswan/plugins/libstrongswan-af-alg.so")):
            self.assertTrue(any(fnmatch.fnmatchcase(path, u) for u in self.real[did].users), path)
        self.assertFalse(any(fnmatch.fnmatchcase("/usr/lib/NetworkManager/VPN/nm-openvpn-service.name", u)
                             for u in self.real["esp"].users))

    def test_built_into_the_kernel(self):
        (self.mods / "modules.builtin").write_text("kernel/crypto/algif_aead.ko\n")
        self.assertIn("va dentro de este núcleo", self.one("algif-aead")["blocked"])
        self.assertIn("solo lo cierra la actualización", kdoors.apply("modblock:algif-aead"))


class ApplyAndUndo(Host):
    def test_apply_writes_its_file_and_undo_takes_it_away(self):
        msg = kdoors.apply("modblock:esp")
        self.assertTrue(msg.startswith("hecho"), msg)
        self.assertIn("arx undo modblock:esp", msg)
        text = Path(kdoors.DROPIN).read_text()
        self.assertIn("install esp4 /bin/false\ninstall esp6 /bin/false\n", text)
        self.assertIn(kdoors.DROPIN, integrity.own_artifacts())                  # un fichero de Arx: no es un aviso
        self.assertEqual(kdoors.applied(), ["modblock:esp"])
        self.assertNotIn("modblock:esp", self.ids())
        self.assertTrue(kdoors.apply("modblock:rxrpc").startswith("hecho"))
        self.assertTrue(kdoors.revert("modblock:esp").startswith("deshecho"))
        text = Path(kdoors.DROPIN).read_text()
        self.assertIn("install rxrpc", text)
        self.assertNotIn("esp4", text)
        kdoors.revert("modblock:rxrpc")
        self.assertFalse(os.path.exists(kdoors.DROPIN))
        self.assertNotIn(kdoors.DROPIN, integrity.own_artifacts())
        self.assertEqual([r["kind"] for r in self.recs], ["proposal_applied"] * 2 + ["proposal_reverted"] * 2)

    def test_what_modprobe_does_not_take_is_left_as_it_was(self):
        kdoors.apply("modblock:esp")
        self.takes = False
        self.assertIn("modprobe no tomó", kdoors.apply("modblock:rxrpc"))
        self.assertEqual(kdoors.applied(), ["modblock:esp"])
        self.assertNotIn("rxrpc", Path(kdoors.DROPIN).read_text())

    def test_the_wrong_ones(self):
        self.assertIn("no conozco", kdoors.apply("modblock:otra"))
        self.assertIn("no está aplicada", kdoors.revert("modblock:esp"))
        kdoors.apply("modblock:esp")
        self.assertIn("ya está aplicada", kdoors.apply("modblock:esp"))
        self.kernel = "6.12.120-1"
        self.assertIn("nada abierto ahí", kdoors.apply("modblock:rxrpc"))

    def test_once_the_kernel_is_fixed_it_says_so(self):
        kdoors.apply("modblock:esp")
        self.assertIsNone(kdoors.status("modblock:esp"))
        self.kernel = "6.12.90-1"
        self.assertIn("puedes deshacerlo", kdoors.status("modblock:esp"))
        self.kernel = "4.19.316-1"                                              # de ese no se sabe
        self.assertIsNone(kdoors.status("modblock:esp"))

    def test_the_other_proposals_of_hardening_are_kept(self):
        from arx import config
        config.write_json(hardening._state_path(), {"sysctl": {"a": {"value": "1"}}, "lockdown": {"applied": True}})
        kdoors.apply("modblock:esp")
        kdoors.revert("modblock:esp")
        st = config.read_json(hardening._state_path(), {})
        self.assertEqual((st["sysctl"], st["lockdown"]), ({"a": {"value": "1"}}, {"applied": True}))


class Commands(Host):
    def out(self, fn, *a):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fn(*a)
        return rc, buf.getvalue()

    def test_proposals_and_undo(self):
        from arx import accounts
        asked = []
        empty = [mock.patch.object(proposals, "_ssh_proposals", lambda: []),
                 mock.patch.object(proposals, "_repeat_proposals", lambda now=None: []),
                 mock.patch.object(proposals, "_print_score", lambda: None),
                 mock.patch.object(accounts, "authorize", lambda perm, what: asked.append((perm, what)) or "ana"),
                 mock.patch.object(response, "undoable", lambda: [])]
        for p in empty:
            p.start()
            self.addCleanup(p.stop)
        rc, text = self.out(proposals.run)
        self.assertEqual(rc, 0)
        self.assertIn("modblock:rxrpc", text)
        self.assertEqual(self.out(proposals.run, "apply", "modblock:rxrpc")[0], 0)
        self.assertIn("arx proposals revert modblock:rxrpc", self.out(proposals.run)[1])
        rc, text = self.out(cli.cmd_undo, mock.Mock(ref=None))
        self.assertEqual((rc, "modblock:rxrpc" in text), (0, True))
        rc, text = self.out(cli.cmd_undo, mock.Mock(ref="modblock:rxrpc"))
        self.assertEqual((rc, kdoors.applied()), (0, []))
        self.assertEqual([a[0] for a in asked], ["configure", "configure"])      # deshacerla pide lo mismo que ponerla

    def test_the_score(self):
        got = kdoors.score_item()
        self.assertFalse(got["ok"])
        self.assertEqual(got["proposal"], "modblock:algif-aead")
        self.assertIn("actualiza el núcleo y reinicia", got["fix"])
        self.kernel = "6.12.120-1"
        self.assertEqual(kdoors.score_item(), {"ok": True, "fix": "", "proposal": None})
        self.kernel = "4.19.316-1"                                              # sin saberlo, ni bien ni mal
        self.assertIsNone(kdoors.score_item())
        self.dep("net/rds/rds")                                                 # este no trae ninguno de esos módulos
        self.assertEqual(kdoors.score_item(), {"ok": True, "fix": "", "proposal": None})


class Refresh(unittest.TestCase):
    """Lo que tools/kdoors/refresh.py lee de cada distribución."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        path = Path(__file__).resolve().parents[1] / "tools" / "kdoors" / "refresh.py"
        spec = importlib.util.spec_from_file_location("kdoors_refresh", path)
        cls.r = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.r)

    def test_ubuntu(self):
        def st(release, status, text=""):
            return {"release_codename": release, "status": status, "description": text}
        doc = {"packages": [
            {"name": "linux", "statuses": [st("bionic", "not-affected", "4.13.0-16.19"), st("noble", "released", "6.8.0-9.9"),
                                           st("plucky", "released", "6.14.0-37.37"), st("trusty", "needed"),
                                           st("upstream", "not-affected", "9.9.9-1"), st("questing", "not-affected")]},
            {"name": "linux-hwe-6.8", "statuses": [st("jammy", "released", "6.8.0-8.8~22.04.1"), st("noble", "DNE")]},
            {"name": "linux-hwe-6.14", "statuses": [st("noble", "not-affected")]},
            {"name": "linux-hwe-6.11", "statuses": [st("noble", "ignored", "superseded by linux-hwe-6.14")]},
            {"name": "linux-aws", "statuses": [st("trusty", "not-affected", "4.4.0-1002.2")]},
            {"name": "linux-aws-6.17", "statuses": [st("noble", "not-affected", "6.17.0-1002.2~24.04.1")]},
            {"name": "linux-nvidia", "statuses": [st("noble", "released", "6.8.0-1.1")]}]}
        self.assertEqual(self.r.ubuntu(doc), (
            {"6.8.0": {"generic": "8.8"}, "6.14.0": {"generic": "37.37"}},
            {"4.4.0": ["aws"], "4.15.0": ["generic"], "6.17.0": ["aws", "generic"]}))
        self.assertEqual(self.r._ubuntu_base("linux-hwe-6.14", "noble", ""), "6.14.0")      # el nombre, aunque sin versión

    def test_debian(self):
        row = "<tr><td>linux{own}</td><td>source</td><td>{rel}</td><td>{ver}</td></tr>\n"
        page = "".join(row.format(own=o, rel=r, ver=v) for o, r, v in (
            ("", "bullseye", "(not affected)"), ("", "bookworm", "6.1.158-1"), ("", "(unstable)", "6.16.9-1"),
            ("", "trixie", "(not&nbsp;affected)"), ("-6.1", "bullseye", "6.1.158-1~deb11u1"),
            ("-5.10", "buster", "(not affected)"), ("", "forky", "(not affected)")))
        self.assertEqual(self.r.debian(page), ({"6.1": "6.1.158-1", "6.16": "6.16.9-1"}, {"5.10": [], "6.12": []}))

    def test_red_hat(self):
        doc = {"affected_release": [{"product_name": "Red Hat Enterprise Linux 9", "package": "kernel-0:5.14.0-9.1.1.el9_8"},
                                    {"product_name": "x", "package": "kernel-rt-0:5.14.0-1.1.1.el9_8"}],
               "package_state": [{"product_name": "Red Hat Enterprise Linux 8", "package_name": "kernel",
                                  "fix_state": "Not affected"},
                                 {"product_name": "Red Hat Enterprise Linux 7", "package_name": "kernel",
                                  "fix_state": "Affected"},
                                 {"product_name": "Red Hat Enterprise Linux 10", "package_name": "kernel-rt",
                                  "fix_state": "Not affected"}]}
        self.assertEqual(self.r.redhat(doc), ({"9": {"8": "5.14.0-9.1.1"}}, {"8": []}))

    def test_what_it_writes_is_what_it_read(self):
        tables = ({"C": {"debian": {"6.1": "6.1.1-1"}, "ubuntu": {"6.8.0": {"aws": "1.1", "generic": "2.2"}}}},
                  {"C": {"ubuntu": {f"{n}.0.0": ["aws", "generic"] for n in range(4, 12)}, "el": {"8": []}}})
        got: dict = {}
        exec(self.r.render(tables, "2026-01-01"), got)   # noqa: S102 - lo que acaba de escribir él mismo
        self.assertEqual((got["DATE"], got["FIXED"]), ("2026-01-01", tables[0]))
        self.assertEqual({d: {b: list(f) for b, f in by.items()} for d, by in got["UNAFFECTED"]["C"].items()},
                         tables[1]["C"])


class WhoAsked(Host):
    def ev(self, alias, uid=33, user="www-data", comm="php-fpm", **kw):
        return {"action": "kernel_code", "kind": "module_request", "decision": "observed", "alias": alias, "n": 1,
                "pid": 42, "uid": uid, "user": user, "comm": comm, "unit": "php-fpm.service", "session_uid": None, **kw}

    def test_the_alias_as_modprobe_reads_it(self):
        for alias, want in (("net-pf-21", ("rds",)), ("net-pf-33", ("rxrpc",)), ("algif-aead", ("algif_aead",)),
                            ("ebt_snat", ("ebt_snat",)), ("xfrm-type-2-50", ("esp4",)), ("crypto-aes-x", ("aes_generic",)),
                            ("net-pf-99", ()), ("fs-overlay", ("overlay",))):
            self.assertEqual(kdoors.modules_of(alias), want, alias)

    def test_an_account_made_it_load(self):
        self.load("rds")
        f, = modguard.findings([self.ev("net-pf-21")])
        self.assertEqual((f["sev"], f["kind"], f["set"], f["item"]), ("med", "kernel_module_new", "kernel_modules", "rds"))
        for words in ("www-data", "php-fpm", "rds", "familia RDS", "php-fpm.service"):
            self.assertIn(words, f["detail"])
        self.assertEqual(intrusion.actor_of(f)[0], "www-data")

    def test_who_is_named(self):
        """Por su ejecutable, si es el que apuntó el núcleo; el nombre que se da a sí mismo se dice como suyo."""
        self.load("rds")
        f, = kdoors.findings([self.ev("net-pf-21", comm="sshd", exe="/usr/bin/python3.12")])
        self.assertIn("www-data, con /usr/bin/python3.12 (pid 42) · php-fpm.service", f["detail"])
        self.assertNotIn("sshd", f["detail"])
        f, = kdoors.findings([self.ev("net-pf-21", comm="sshd", exe=None)])
        self.assertIn("se hace llamar «sshd»", f["detail"])

    def test_through_a_service(self):
        """Lo que pide un servicio por una cuenta: con el servicio, y cómo saber quién."""
        self.load("rds")
        self.load("rxrpc")
        root = {"uid": 0, "user": "root", "comm": "charon-nm", "exe": "/usr/lib/ipsec/charon-nm"}
        f, = kdoors.findings([self.ev("net-pf-21", **root, unit="NetworkManager.service")])
        self.assertEqual((f["sev"], f["item"]), ("low", "rds"))
        self.assertIn("vía NetworkManager.service", f["detail"])
        self.assertIn("journalctl -u NetworkManager.service", f["why"])
        self.assertEqual(kdoors.findings([self.ev("net-pf-33", **root, unit="virtqemud.service")])[0]["sev"], "med")
        for unit in ("otra.service", "udisks2.service.d", "NetworkManager.service-x", "", None):
            self.assertEqual(kdoors.findings([self.ev("net-pf-21", **root, unit=unit)]), [], unit)
        f, = kdoors.findings([self.ev("net-pf-21", unit="NetworkManager.service")])       # una cuenta: la cuenta
        self.assertNotIn("vía", f["detail"])
        self.assertEqual(f["sev"], "med")
        self.kernel = "6.12.57-1"
        kdoors.apply("modblock:esp")
        f, = kdoors.findings([self.ev("xfrm-type-2-50", **root, unit="NetworkManager.service")])
        self.assertEqual(f["sev"], "low")
        self.assertIn("vía NetworkManager.service", f["detail"])

    def test_a_flaw_not_fixed_here_is_serious(self):
        self.load("rxrpc")
        f, = kdoors.findings([self.ev("net-pf-33")])
        self.assertEqual(f["sev"], "high")
        self.assertIn(RXRPC, f["why"])
        self.kernel = "6.12.120-1"
        self.assertEqual(kdoors.findings([self.ev("net-pf-33")])[0]["sev"], "med")

    def test_what_is_not_told(self):
        for m in ("rds", "nft_ct", "overlay"):
            self.load(m)
        self.assertEqual(kdoors.findings([self.ev("net-pf-21", uid=0, user="root")]), [])     # root
        self.assertEqual(kdoors.findings([self.ev("nft-expr-ct")]), [])                        # el cortafuegos
        self.assertEqual(kdoors.findings([self.ev("net-pf-99")]), [])                          # nadie lo atiende
        self.assertEqual(kdoors.findings([self.ev("fs-overlay")])[0]["sev"], "low")            # contenedores sin root
        self.known = {"rds"}
        self.assertEqual(kdoors.findings([self.ev("net-pf-21")]), [])                          # aquí es normal

    def test_one_that_is_still_loading(self):
        self.assertEqual(kdoors.findings([self.ev("net-pf-21")], now=10.0), [])
        self.assertEqual(kdoors.sweep(now=12.0), [])
        self.load("rds")
        self.assertEqual([f["item"] for f in kdoors.sweep(now=14.0)], ["rds"])
        self.assertEqual(kdoors.sweep(now=16.0), [])
        kdoors.findings([self.ev("net-pf-33")], now=20.0)                                      # nunca llegó a cargar
        self.assertEqual(kdoors.sweep(now=20.0 + kdoors.LATE_S + 1), [])
        self.assertEqual(kdoors._late, [])

    def test_the_sweep_does_not_repeat_it_without_who(self):
        proc = self.d / "proc"
        (proc / "modules").write_text("rds 1 0 - Live 0x0\n")
        got = lambda: [f["item"] for f in sensors.detect_kernel_modules(   # noqa: E731
            proc_root=str(proc), sys_root=str(self.d / "nada"), check_hidden=False)]
        self.assertEqual(got(), ["rds"])
        self.load("rds")
        kdoors.findings([self.ev("net-pf-21")])
        self.assertEqual(got(), [])
        (proc / "modules").write_text("rds 1 0 - Live 0x0 (OE)\n")
        self.assertEqual(got(), ["rds"])                                    # uno de fuera del árbol se dice siempre

    def test_a_new_module_waits_a_sweep_for_who(self):
        from arx.modules import guard
        guard._modules_waiting.clear()
        self.addCleanup(guard._modules_waiting.clear)
        low = {"sev": "low", "kind": "kernel_module_new", "item": "rds"}
        bad = {"sev": "crit", "kind": "kernel_module_new", "item": "raro"}
        hidden = {"sev": "crit", "kind": "kernel_module_hidden"}
        self.assertEqual(guard._who_first([low, bad, hidden]), [bad, hidden])      # lo grave no espera
        self.assertEqual(guard._who_first([low, bad]), [low, bad])
        self.assertEqual(guard._who_first([]), [])                                  # lo contó el gate entre tanto
        self.assertEqual(guard._who_first([low]), [])

    def test_someone_asks_for_what_was_closed(self):
        kdoors.apply("modblock:rxrpc")
        f, = kdoors.findings([self.ev("net-pf-33")])
        self.assertEqual((f["sev"], f["kind"], f["target"]["module"]), ("high", "kernel_module_request", "rxrpc"))
        self.assertIn("arx undo modblock:rxrpc", f["why"])
        f, = kdoors.findings([self.ev("net-pf-33", uid=0, user="root", comm="mount.afs")])
        self.assertEqual(f["sev"], "low")                                   # algo de root lo necesita: cómo abrirlo
        self.assertIn("arx undo modblock:rxrpc", f["why"])

    def test_many_at_once(self):
        f, = kdoors.findings([self.ev(None, n=40)])
        self.assertEqual((f["sev"], f["kind"]), ("med", "kernel_module_request"))
        self.assertIn("40", f["detail"])
        self.assertIn("kernel_module_request", kinds._PLANS)

    def test_many_at_once_from_root(self):
        """Como una sola: root no necesita que se los pidan y los hilos del núcleo prueban de uno en uno; un servicio que
        pide por otros sí se dice."""
        for who in ({"uid": 0, "user": "root", "comm": "cryptomgr_probe", "unit": None}, {"uid": None, "user": None},
                    {"uid": 0, "user": "root", "unit": "web.service"}):
            self.assertEqual(kdoors.findings([self.ev(None, n=40, **who)]), [], who)
        f, = kdoors.findings([self.ev(None, n=40, uid=0, user="root", unit="NetworkManager.service")])
        self.assertEqual((f["sev"], f["kind"]), ("med", "kernel_module_request"))


class KexecLimit(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = str(self.d / "s"), str(self.d / "c")
        self.value = "-1"
        for p in (mock.patch.object(hardening, "sysctl", lambda k: self.value if k == hardening.KEXEC_LIMIT else None),
                  mock.patch.object(hardening, "_write_sysctl", self.write),
                  mock.patch.object(hardening, "SYSCTL_DROPIN", str(self.d / "90.conf")),
                  mock.patch.object(hardening, "KEXEC_LOADED", str(self.d / "loaded")),
                  mock.patch.object(hardening, "KEXEC_DEFAULT", str(self.d / "kexec")),
                  mock.patch.object(response, "record", lambda rec: None)):
            p.start()
            self.addCleanup(p.stop)

    def write(self, key, value):
        """Como el núcleo: solo baja, y -1 no se escribe."""
        if key != hardening.KEXEC_LIMIT or int(value) < 0 or (self.value != "-1" and int(value) >= int(self.value)):
            return False
        self.value = value
        return True

    def pid(self):
        return [p["id"] for p in hardening.sysctl_proposals()]

    def test_offered_where_nothing_uses_kexec(self):
        self.assertEqual(self.pid(), ["sysctl:kernel.kexec_load_limit_reboot"])
        (self.d / "loaded").write_text("1\n")
        self.assertEqual(self.pid(), [])
        (self.d / "loaded").write_text("0\n")
        (self.d / "kexec").write_text('# x\nLOAD_KEXEC=true\n')
        self.assertEqual(self.pid(), [])
        (self.d / "kexec").write_text('LOAD_KEXEC=false\n')
        self.assertEqual(len(self.pid()), 1)
        self.value = "0"
        self.assertEqual(self.pid(), [])

    def test_undoing_it_says_when(self):
        self.assertIn("hecho", hardening.apply_sysctl(self.pid()[0]))
        self.assertIn("\n-kernel.kexec_load_limit_reboot = 0\n", (self.d / "90.conf").read_text())
        msg = hardening.revert_sysctl("sysctl:kernel.kexec_load_limit_reboot")
        self.assertIn("en el próximo reinicio", msg)
        self.assertFalse((self.d / "90.conf").exists())


if __name__ == "__main__":
    unittest.main()
