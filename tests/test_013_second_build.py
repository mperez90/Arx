"""0.1.3 · A44: la segunda construcción (otra imagen, otro corredor) y la comparación que dice qué difiere."""
from __future__ import annotations

import contextlib
import gzip
import hashlib
import importlib.util
import io
import re
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("compare_packages", REPO / "packaging/compare-packages.py")
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def pyz(body="print(1)\n"):
    out = io.BytesIO(b"#!/usr/bin/env python3\n")
    out.seek(0, 2)
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(zipfile.ZipInfo("arx/cli.py"), body)
    return out.getvalue()


def tarball(files, comp="xz"):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=f"w:{comp}") as t:
        for name, (body, mode) in files.items():
            i = tarfile.TarInfo(name)
            i.size, i.mode = len(body), mode
            t.addfile(i, io.BytesIO(body))
    return out.getvalue()


def deb(body=b"x", mode=0o644, postinst=b"#!/bin/sh\n", comp="xz"):
    out = b"!<arch>\n"
    for name, raw in (("debian-binary", b"2.0\n"), ("control.tar.xz", tarball({"./postinst": (postinst, 0o755)})),
                      ("data.tar.xz", tarball({"./usr/bin/arx": (body, mode)}, comp))):
        out += f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(raw):<10}`\n".encode() + raw + b"\n" * (len(raw) & 1)
    return out


def header(tags):
    index, store = b"", b""
    for tag, v in tags.items():
        if isinstance(v, str):
            typ, n, raw = 6, 1, v.encode() + b"\0"
        elif isinstance(v, bytes):
            typ, n, raw = 7, len(v), v
        elif isinstance(v[0], str):
            typ, n, raw = 8, len(v), b"".join(x.encode() + b"\0" for x in v)
        else:
            typ, n, raw = 4, len(v), struct.pack(f">{len(v)}I", *v)
            store += b"\0" * (-len(store) % 4)
        index += struct.pack(">IIiI", tag, typ, len(store), n)
        store += raw
    return b"\x8e\xad\xe8\x01" + b"\0" * 4 + struct.pack(">II", len(tags), len(store)) + index + store


def rpm(body=b"x", version="4.18.2", level=9, **tags):
    cpio = b""
    for name, data in ((b"./usr/bin/arx", body), (b"TRAILER!!!", b"")):
        f = (1, 0o100755, 0, 0, 1, 7, len(data), 0, 0, 0, 0, len(name) + 1, 0)
        cpio += b"070701" + b"".join(b"%08x" % x for x in f) + name + b"\0"
        cpio += b"\0" * (-len(cpio) % 4) + data
        cpio += b"\0" * (-len(cpio) % 4)
    payload = gzip.compress(cpio, level, mtime=0)
    head = header({1000: "arx", 1024: tags.get("postin", "true\n"), 1035: [hashlib.sha256(body).hexdigest()],
                   1064: version, 1116: [0], 1117: ["arx"], 1118: ["/usr/bin/"],
                   5092: [tags.get("digest") or hashlib.sha256(payload).hexdigest()]})
    sig = header({273: hashlib.sha256(head).hexdigest(), 1000: [len(head + payload) + tags.get("off", 0)],
                  1004: hashlib.md5(head + payload).digest(), 1007: [tags.get("archive", len(cpio))],
                  1008: tags.get("reserved", b"\0" * 32)})
    lead = b"\xed\xab\xee\xdb\x03\0\0\0" + struct.pack(">H", tags.get("arch", 1)) + tags.get("name", b"arx").ljust(86, b"\0")
    return lead + sig + b"\0" * (-len(sig) % 8) + head + payload


class Compare(unittest.TestCase):
    def run_on(self, a, b):
        with tempfile.TemporaryDirectory() as d:
            for side, given in (("a", a), ("b", b)):
                (Path(d) / side).mkdir()
                for name, raw in {"arx.pyz": pyz(), "arx_all.deb": deb(), "arx.noarch.rpm": rpm(), **given}.items():
                    if raw is not None:
                        (Path(d) / side / name).write_bytes(raw)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cp.main([f"{d}/a", f"{d}/b"])
        return rc, out.getvalue()

    def test_identical(self):
        rc, out = self.run_on({}, {})
        self.assertEqual((rc, out.count("identical")), (0, 3), out)

    def test_it_names_the_file_inside_that_differs(self):
        rc, out = self.run_on({}, {"arx.pyz": pyz("print(1)\nprint(2)\n"), "arx_all.deb": deb(b"y", 0o755),
                                   "arx.noarch.rpm": rpm(b"y")})
        self.assertEqual(rc, 1)
        self.assertRegex(out, r"arx/cli\.py: content \(from line 2")
        self.assertRegex(out, r"\./usr/bin/arx: content")
        self.assertIn("./usr/bin/arx: mode '0o644' / '0o755'", out)
        self.assertIn("/usr/bin/arx: FILEDIGESTS", out)

    def test_an_install_script_that_differs(self):
        rc, out = self.run_on({}, {"arx_all.deb": deb(postinst=b"#!/bin/sh\nid\n"), "arx.noarch.rpm": rpm(postin="id\n")})
        self.assertEqual(rc, 1)
        self.assertIn("control: ./postinst: content (from line 2", out)
        self.assertIn("POSTIN: content (from line 1", out)

    def test_the_version_of_rpm_is_the_only_thing_that_may_change(self):
        rc, out = self.run_on({}, {"arx.noarch.rpm": rpm(version="4.20.1")})
        self.assertEqual(rc, 0, out)
        self.assertIn("RPMVERSION '4.18.2' / '4.20.1'", out.replace("RPMVERSION: ", "RPMVERSION "))
        rc, out = self.run_on({}, {"arx.noarch.rpm": rpm(version="4.20.1; id")})
        self.assertEqual(rc, 1, out)

    def test_same_files_with_another_compression_is_a_difference(self):
        big = b"".join(b"%d," % (i * i) for i in range(4000))
        rc, out = self.run_on({"arx.noarch.rpm": rpm(big), "arx_all.deb": deb(big)},
                              {"arx.noarch.rpm": rpm(big, level=1), "arx_all.deb": deb(big, comp="gz")})
        self.assertEqual(rc, 1)
        self.assertEqual(out.count("same files, another compression"), 2, out)

    def test_a_package_whose_own_digests_do_not_match(self):
        rc, out = self.run_on({}, {"arx.noarch.rpm": rpm(digest="0" * 64)})
        self.assertEqual(rc, 1)
        self.assertIn("second: PAYLOADDIGEST is not the one of the payload", out)

    def test_the_start_of_the_file_and_the_signature_header_are_compared_too(self):
        rc, out = self.run_on({}, {"arx.noarch.rpm": rpm(arch=19)})
        self.assertEqual(rc, 0, out)
        self.assertIn("lead: architecture number of the building machine 1 / 19", out)
        for change, said in (({"name": b"otro"}, "lead: content"), ({"archive": 1}, "signature header: entry 0: tag 1007"),
                             ({"reserved": b"\0" * 31 + b"x"}, "second: signature header: the reserved space is not empty"),
                             ({"off": 1}, "second: signature header: the size is not the one of the package")):
            with self.subTest(said):
                rc, out = self.run_on({}, {"arx.noarch.rpm": rpm(**change)})
                self.assertEqual(rc, 1, out)
                self.assertIn(said, out)

    def test_what_is_missing_or_unreadable_is_not_a_match(self):
        self.assertEqual(self.run_on({}, {"arx_all.deb": None})[0], 2)
        self.assertEqual(self.run_on({}, {"arx.noarch.rpm": b"no"})[0], 2)
        twice = pyz()
        with self.assertRaises(cp.Unreadable):
            cp._once({"a": 1}, "a", (b"", {}))
        self.assertTrue(twice)


class Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ci = (REPO / ".github/workflows/ci.yml").read_text()
        parts = re.split(r"(?m)^  ([\w-]+):\n", ci[ci.index("\njobs:\n"):])
        cls.jobs = dict(zip(parts[1::2], parts[2::2]))
        cls.images = {n: ref for ref, n in re.findall(r"(?m)^FROM (\S+) AS (\S+)$",
                                                      (REPO / ".github/ci-images/Dockerfile").read_text())}

    def test_the_two_builds_share_neither_image_runner_nor_cache(self):
        first, second = self.jobs["build-package"], self.jobs["second-build"]
        self.assertIn("ARX_BUILDER: second_builder", second)
        self.assertNotEqual(self.images["builder"], self.images["second_builder"])
        runner = [re.search(r"runs-on: (\S+)", j).group(1) for j in (first, second)]
        self.assertNotEqual(*runner)
        for j in (first, second):
            self.assertNotRegex(j, r"actions/cache|(?m:^\s+cache(-from)?:)|type=gha")
        self.assertLess(second.index("in-builder.sh"), second.index("download-artifact"))   # construye sin ver lo otro
        self.assertNotIn("continue-on-error", second)

    def test_signing_and_publishing_wait_for_the_match(self):
        for job in ("repos", "release"):
            self.assertRegex(self.jobs[job], r"(?m)^    needs: \[[^\]]*\bsecond-build\b")
        self.assertIn("needs.second-build.result == 'success'", self.jobs["repos"])

    def test_the_builder_installs_nothing_without_a_fixed_date(self):
        sh = (REPO / "packaging/in-builder.sh").read_text()
        self.assertLess(sh.index("apt sources without a fixed date"), sh.index("update -qq"))
        self.assertIn("-e CI ", sh)

    def test_the_rpm_header_does_not_depend_on_the_distribution(self):
        sh = (REPO / "packaging/build-rpm.sh").read_text(encoding="utf-8")
        self.assertRegex(sh, r'MAGIC="\$TOP/magic" rpmbuild --define "_vendor pc"')
        rules = re.search(r"""(?s)cat > "\$TOP/magic" <<'EOF'\n(.*?)\nEOF\n""", sh).group(1)
        for line in rules.split("\n"):
            self.assertEqual(len(line.split("\t")), 4, line)
        self.assertRegex(rules, r"#!/bin/sh\t.* script text executable")


if __name__ == "__main__":
    unittest.main()
