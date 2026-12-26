"""0.1.3: los guiones de los paquetes instalados se sellan y se comparan con los del paquete firmado (pkgscripts)."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import contextlib  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
import test_0112_lim_confianza_manifiestos as base  # noqa: E402

from arx import openpgp  # noqa: E402
from arx.modules import aptchain, pkgscripts, pkgseal, rpmdb, rpmtrust  # noqa: E402

FILES = {"usr/bin/tool": b"tool\n"}


def deb(version, scripts, pkg="tool"):
    ctl = {"control": f"Package: {pkg}\nVersion: {version}\nArchitecture: amd64\nDescription: t\n".encode(),
           "md5sums": "".join(f"{hashlib.md5(d).hexdigest()}  {p}\n" for p, d in FILES.items()).encode(),
           **{k: v.encode() for k, v in scripts.items()}}
    return base._ar([("debian-binary", b"2.0\n"), ("control.tar.gz", base._tar(ctl)),
                     ("data.tar.gz", base._tar(FILES))])


class Dpkg(unittest.TestCase):
    def setUp(self):
        self.r = base.Repo(self, _pgptest.Key(b"\x07" * 32))
        self.info = os.path.join(self.r.d, "info")
        self.run = os.path.join(self.r.d, "run")
        os.makedirs(self.run)
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": self.run})
        p.start()
        self.addCleanup(p.stop)

    def put(self, version, scripts, publish=True, cache=True):
        data = deb(version, scripts)
        if publish:
            self.r.publish(data, "tool", version, "amd64", cache=cache)
        self.r.install(data, "tool", version, "amd64")
        for n in pkgscripts.NAMES:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(self.info, "tool." + n))
        for n, text in scripts.items():
            self.write(n, text)

    def write(self, name, text):
        with open(os.path.join(self.info, "tool." + name), "w", encoding="utf-8") as f:
            f.write(text)

    def scripts(self):
        return [f for f in pkgseal.findings(known=()) if f["kind"] == "pkg_script_changed"]

    def test_install_upgrade_and_reinstall_are_quiet(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n", "postrm": "#!/bin/sh\nexit 0\n"})
        self.assertEqual(self.r.update()["verified"], 1)
        self.assertEqual(self.scripts(), [])
        self.put("1.1", {"prerm": "#!/bin/sh\ntrue\n", "triggers": "interest-noawait /x\n"})
        self.r.update()
        self.assertEqual(self.r.kinds(), set())
        self.put("1.1", {"prerm": "#!/bin/sh\ntrue\n", "triggers": "interest-noawait /x\n"})
        self.r.update()
        self.assertEqual(self.r.kinds(), set())
        self.assertEqual(sorted(pkgseal.load()["pkgs"]["tool:amd64"]["scr"]), ["prerm", "triggers"])

    def test_differs_from_the_signed_package(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"})
        self.r.update()
        self.write("prerm", "#!/bin/sh\necho other\n")
        self.r.update()
        found = self.scripts()
        self.assertEqual([(f["sev"], f["target"]["package"]) for f in found], [("crit", "tool:amd64")])
        self.assertIn("prerm", found[0]["detail"])
        self.assertIn("no son los del paquete", found[0]["detail"])
        self.r.update()
        self.assertEqual(len(self.scripts()), 1)                # sigue mientras siga así
        self.assertEqual(pkgseal.findings(known={found[0]["item"]}), [])
        self.write("prerm", "#!/bin/sh\n")
        self.r.update()
        self.assertEqual(self.scripts(), [])

    def test_first_look_uses_the_signed_package(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"})
        self.write("postinst", "#!/bin/sh\necho added\n")
        self.r.update()
        self.assertEqual([f["sev"] for f in self.scripts()], ["crit"])

    def test_local_package_is_compared_with_its_seal(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"}, publish=False)
        self.r.update()
        self.assertEqual(self.scripts(), [])
        self.write("prerm", "#!/bin/sh\necho other\n")
        self.r.update()
        self.assertEqual([f["sev"] for f in self.scripts()], ["high"])

    def test_accepted_content_is_the_new_seal(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"}, publish=False)
        self.r.update()
        self.write("prerm", "#!/bin/sh\necho mine\n")
        self.r.update()
        item = self.scripts()[0]["item"]
        with mock.patch.object(pkgseal, "_accepted", lambda: {item}):
            self.r.update()
        self.assertEqual(self.scripts(), [])
        self.r.update()
        self.assertEqual(self.scripts(), [])
        self.write("prerm", "#!/bin/sh\necho another\n")
        self.r.update()
        self.assertEqual(len(self.scripts()), 1)

    def test_removed_package_keeps_its_postrm(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n", "postrm": "#!/bin/sh\n"})
        self.r.update()
        os.unlink(os.path.join(self.info, "tool.prerm"))
        stanza = "Package: tool\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 1.0\n"
        with open(self.r.status, "w") as f:
            f.write(stanza)
        for _ in range(2):
            self.r.update()
            self.assertEqual(self.scripts(), [])
        self.write("postrm", "#!/bin/sh\necho other\n")
        self.r.update()
        self.assertEqual([f["target"]["package"] for f in self.scripts()], ["tool:amd64"])
        self.assertEqual(pkgseal.packages(pkgseal.load()), {})

    def test_the_record_survives_and_is_covered_by_the_root(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"})
        self.r.update()
        store = pkgseal.load()
        store["pkgs"]["tool:amd64"]["scr"]["prerm"] = "0" * 64
        self.assertNotEqual(pkgseal.root_of(store["pkgs"]), store["root"])

    def test_hook_says_it_once(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"})
        self.r.update()
        self.assertEqual(pkgseal.hook_scripts(), [])
        self.assertTrue(os.path.exists(os.path.join(self.run, pkgseal.SCRIPTS_STAMP)))
        self.write("prerm", "#!/bin/sh\necho other\n")
        stamp = os.path.join(self.run, pkgseal.SCRIPTS_STAMP)
        os.utime(stamp, (1, 1))
        self.assertEqual([f["sev"] for f in pkgseal.hook_scripts()], ["high"])
        self.assertEqual(pkgseal.hook_scripts(), [])
        self.assertGreater(os.stat(stamp).st_mtime, 1)        # ya está dicho: no se vuelve a leer hasta otro cambio
        with open(os.path.join(self.run, pkgseal.SCRIPTS_SAID)) as f:
            self.assertEqual(len(json.load(f)), 1)

    def test_hook_does_not_judge_a_version_not_sealed_yet(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"})
        self.r.update()
        self.put("1.1", {"prerm": "#!/bin/sh\ntrue\n"})
        self.assertEqual(pkgseal.hook_scripts(), [])

    def test_a_change_brings_the_pass_forward(self):
        self.put("1.0", {"prerm": "#!/bin/sh\n"})
        old = list(pkgseal._scr_look)
        self.addCleanup(lambda: pkgseal._scr_look.__setitem__(slice(None), old))
        pkgseal._scr_look[:] = [0.0, pkgscripts.signature(self.info), False]
        now = time.monotonic() + 1000
        self.assertFalse(pkgseal._scripts_moved(now))
        self.write("prerm", "#!/bin/sh\necho other\n")
        self.assertFalse(pkgseal._scripts_moved(now + 1))          # una mirada por minuto
        self.assertTrue(pkgseal._scripts_moved(now + 61))

    def test_reads_only_regular_files(self):
        self.put("1.0", {})
        os.symlink("/dev/null", os.path.join(self.info, "tool.prerm"))
        self.assertEqual(pkgscripts.installed("tool", "amd64", info=self.info), {"prerm": pkgscripts.NOT_FILE})

    def test_manifest_carries_the_scripts(self):
        m = aptchain.deb_manifest(self.r._tmpdeb(deb("1.0", {"preinst": "a\n", "config": "b\n"})))
        self.assertEqual(m["scripts"], {"preinst": hashlib.sha256(b"a\n").hexdigest(),
                                        "config": hashlib.sha256(b"b\n").hexdigest()})


def header(key=None, preun=b"true", loose=None):
    """Una cabecera de rpm con su región, firmada o no; `loose`: un guion fuera de la región."""
    data, entries = bytearray(), []
    for tag, val in ((1000, b"tool"), (1001, b"1"), (1002, b"1"), (1022, b"noarch"), (1025, preun)):
        entries.append((tag, rpmdb.STRING, len(data), 1))
        data += val + b"\0"
    off, ril = len(data), len(entries) + 1
    data += struct.pack(">iiii", 63, rpmdb.BIN, -ril * 16, 16)
    region = [(63, rpmdb.BIN, off, 16)] + entries
    signed = rpmdb.HEADER_MAGIC + struct.pack(">ii", ril, off + 16) + \
        b"".join(struct.pack(">iiii", *e) for e in region) + bytes(data[:off + 16])
    extra = []
    if key is not None:
        sig = key.detached(signed)
        extra.append((268, rpmdb.BIN, len(data), len(sig)))
        data += sig
    if loose:
        extra.append((1026, rpmdb.STRING, len(data), 1))
        data += loose + b"\0"
    every = region + extra
    return struct.pack(">ii", len(every), len(data)) + b"".join(struct.pack(">iiii", *e) for e in every) + bytes(data)


class Rpm(unittest.TestCase):
    def setUp(self):
        self.key = _pgptest.Key(b"\x05" * 32)
        self.certs = openpgp.read_keyring(self.key.keyring())

    def sweep(self, blobs, before=None):
        con = SimpleNamespace(execute=lambda _q: SimpleNamespace(fetchall=lambda: [(i,) for i in range(len(blobs))]))
        fake = SimpleNamespace(_query=lambda fn: fn(con), _header=lambda _c, i: rpmdb.Header(blobs[i]))
        with mock.patch.object(rpmdb, "db", lambda: fake):
            return pkgscripts.rpm_sweep(before or {}, self.certs)

    def test_signed_and_unsigned_are_quiet(self):
        for blob in (header(self.key), header()):
            now, bad = self.sweep([blob])
            self.assertEqual(bad, [])
            self.assertEqual(self.sweep([blob], now), (now, []))

    def test_unsigned_content_that_changed(self):
        now, _ = self.sweep([header()])
        again, bad = self.sweep([header(preun=b"false")], now)
        self.assertEqual([b["why"] for b in bad], ["changed"])
        self.assertEqual(again, now)                                  # el sello sigue siendo el de antes

    def test_a_script_outside_the_signed_part(self):
        _now, bad = self.sweep([header(self.key, loose=b"true")])
        self.assertEqual([b["why"] for b in bad], ["outside"])

    def test_script_tags(self):
        self.assertTrue({1023, 1024, 1025, 1026, 1065, 5020, 5103, 5108} <= rpmdb.SCRIPT_TAGS)
        self.assertFalse({5109, 1000, 1027} & rpmdb.SCRIPT_TAGS)

    def test_findings(self):
        store = {"pkgs": {pkgscripts.SEAL_KEY: {"ver": "", "lvl": "scripts", "rpm": {}, "rpm_bad": [
            {"pkg": "tool", "nevra": "tool-1-1.noarch", "why": "changed", "d": "x"},
            {"pkg": "tool", "nevra": "tool-2-1.noarch", "why": "forged", "d": "y"}]}}}
        self.assertEqual([f["sev"] for f in pkgseal._script_findings(store, set())], ["high", "crit"])
        self.assertEqual(rpmtrust._pinned_ids([]) or set(), set())


class Command(unittest.TestCase):
    def test_check_scripts_never_stops_dpkg(self):
        from arx import cli
        f = pkgseal.script_finding("tool:amd64", "1", ["prerm"], False, "i")
        err = io.StringIO()
        with mock.patch.object(cli, "_is_root", lambda: True), mock.patch.object(pkgseal, "hook_scripts", lambda: [f]), \
                mock.patch("arx.modules.upgrade_permit._record") as rec, \
                mock.patch("arx.modules.upgrade_permit._say"), contextlib.redirect_stderr(err):
            rc = cli.main(["authorize-upgrade", "--check", "scripts"])
        self.assertEqual(rc or 0, 0)
        self.assertEqual(rec.call_args[0][0], "pkg_script_changed")
        self.assertIn("prerm", err.getvalue())


if __name__ == "__main__":
    unittest.main()
