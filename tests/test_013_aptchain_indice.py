"""aptchain.deb_records: lo que se saca de un índice Packages, leído por trozos, es lo mismo que leyéndolo línea a línea."""
import gzip
import lzma
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import aptchain  # noqa: E402

FIELDS = ("architecture", "version", "sha256", "size", "filename")


def by_lines(text: str, wanted: set, known: set) -> dict:
    """La lectura de referencia: una línea detrás de otra."""
    out, cur, keep = {}, {}, False

    def close():
        k = (cur.get("package"), cur.get("architecture"), cur.get("version"))
        if keep and cur.get("filename") and k in wanted and aptchain._HEX64.match(cur.get("sha256") or ""):
            out[k] = {"sha256": cur["sha256"], "size": int(cur.get("size") or 0), "filename": cur["filename"]}
    for line in text.split("\n"):
        if not line:
            close()
            cur, keep = {}, False
        elif line.startswith("Package: "):
            close()
            cur = {"package": line[9:].strip()}
            if keep := cur["package"] in {w[0] for w in wanted}:
                known.add(cur["package"])
        elif keep and line[0] not in " \t":
            k, sep, v = line.partition(": ")
            if sep and k.lower() in FIELDS:
                cur[k.lower()] = v.strip()
    close()
    return out


def entry(name, version="1", arch="amd64", sha="a" * 64, extra="", size="12"):
    return (f"Package: {name}\nArchitecture: {arch}\nVersion: {version}\n{extra}Filename: pool/{name}_{version}.deb\n"
            f"Size: {size}\nSHA256: {sha}\nDescription: ñ {name}\n .\n Package: otro\n Version: 9\n")


class TheIndex(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name)

    def both(self, text, wanted):
        """Con trozos de varios tamaños y en los tres formatos, lo mismo que por líneas."""
        want_known = set()
        want = by_lines(text, wanted, want_known)
        data = text.encode()
        for name, put in (("Packages", bytes), ("Packages.gz", gzip.compress), ("Packages.xz", lzma.compress)):
            path = self.d / name
            path.write_bytes(put(data))
            for block in (1, 7, 64, 1000, 1 << 20):
                known = set()
                with mock.patch.object(aptchain, "INDEX_BLOCK", block):
                    self.assertEqual((aptchain.deb_records(str(path), wanted, known), known), (want, want_known), (name, block))
        return want

    def test_the_same_as_line_by_line(self):
        a, b, c = ("a", "amd64", "1"), ("b", "amd64", "2"), ("c", "all", "1")
        whole = entry("a") + "\n" + entry("aa") + "\n" + entry("b", "2", extra="Depends: a\nX-Package: b\n") + "\n" + entry("c", arch="all")
        self.assertEqual(set(self.both(whole, {a, b, c})), {a, b, c})
        self.assertEqual(set(self.both(whole.rstrip("\n"), {c})), {c}, "sin el último salto de línea")
        self.assertEqual(set(self.both("\n\n" + whole + "\n\n\n", {a, c})), {a, c})
        self.assertEqual(set(self.both(entry("a") + entry("b", "2"), {a, b})), {a, b}, "sin línea vacía entre ellas")
        self.assertEqual(self.both(whole, {("a", "amd64", "3")}), {}, "el nombre sí, la versión no")
        for broken in (entry("a", sha="z" * 64), entry("a").replace("SHA256", "SHA1"), entry("a").replace("Filename", "File"), "", "\n"):
            self.assertEqual(self.both(broken, {a}), {})

    def test_many_at_random(self):
        rnd = random.Random(13)
        for _ in range(15):
            names = [(rnd.choice("abcde") * rnd.randint(1, 3), str(rnd.randint(1, 3))) for _ in range(30)]
            text = "".join(entry(n, v, sha=rnd.choice("0f") * 64, extra=rnd.choice(("", "Section: x\n", "Tag: a,\n b\n")))
                           + "\n" * rnd.randint(0, 2) for n, v in names)
            self.both(text, {(n, "amd64", v) for n, v in rnd.sample(names, 6)})

    def test_an_index_that_cannot_be_read(self):
        good = gzip.compress((entry("a") + "\n").encode() * 50)
        for name, data in (("x.gz", good[:-20]), ("y.gz", b"nada"), ("z.xz", b"nada"), ("Packages", entry("a", size="x").encode())):
            (self.d / name).write_bytes(data)
            self.assertEqual(aptchain.deb_records(str(self.d / name), {("a", "amd64", "1")}), {}, name)
        self.assertEqual(aptchain.deb_records(str(self.d / "no"), {("a", "amd64", "1")}), {})


if __name__ == "__main__":
    unittest.main()
