"""W9 · statsig: la firma de un fichero para las cachés del barrido, con ctime y sin fiarse de lo recién cambiado.

En Rocky 9 aarch64 (CONFIG_HZ=100) dos escrituras dentro del mismo tic de 10 ms dejan las mismas fechas: una caché por
(tamaño, mtime, ctime) daba por igual un fichero cambiado justo después de leerlo. Y sin ctime, `touch -d` devolvía el
mtime tras reescribir con el mismo tamaño: el hash, el veredicto o el análisis de antes pasaban al contenido nuevo.
"""
import collections
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import statsig  # noqa: E402
import _settled  # noqa: E402


class Rule(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.p = os.path.join(self.d, "f")
        with open(self.p, "w") as f:
            f.write("x")

    def test_a_file_that_just_changed_is_racy_and_an_old_one_is_not(self):
        st = os.stat(self.p)
        self.assertFalse(statsig.settled(st))
        self.assertTrue(statsig.racy(statsig.sig(st)))
        self.assertIsNone(statsig.stamp(st))
        later = st.st_ctime_ns + statsig.RACY_NS + 1
        self.assertTrue(statsig.settled(st, later))
        self.assertEqual(statsig.sig(st, later), (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
        self.assertIsNotNone(statsig.stamp(st, later))

    def test_a_racy_signature_matches_nothing_not_even_itself_rebuilt(self):
        st = os.stat(self.p)
        a, b = statsig.sig(st), statsig.sig(st)
        self.assertNotEqual(a, b)
        self.assertNotEqual(("x", a), ("x", b))  # dentro de una tupla tampoco acierta
        self.assertTrue(statsig.racy((("x", a),)))
        self.assertFalse(statsig.racy((("x", (1, 2)),)))
        self.assertEqual(repr(a), "racy")

    def test_putting_the_mtime_back_does_not_give_the_same_signature(self):
        _settled.start(self)
        st1 = os.stat(self.p)
        time.sleep(0.05)  # otro tic del reloj del kernel, también con HZ=100
        with open(self.p, "w") as f:
            f.write("y")  # mismo tamaño
        os.utime(self.p, ns=(st1.st_atime_ns, st1.st_mtime_ns))  # `touch -d`: el mtime vuelve; el ctime no
        st2 = os.stat(self.p)
        self.assertEqual((st1.st_size, st1.st_mtime_ns), (st2.st_size, st2.st_mtime_ns))
        self.assertNotEqual(statsig.sig(st1), statsig.sig(st2))


class SecurityCaches(unittest.TestCase):
    """Las cachés cuyo acierto hereda un juicio: el hash de la huella (veredictos), el del gate (reglas por hash), el
    análisis estático y la integridad de un fichero vigilado."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.p = os.path.join(self.d, "tool")

    def write(self, text):
        with open(self.p, "w") as f:
            f.write(text)

    def rewrite_keeping_size_and_mtime(self, text):
        st = os.stat(self.p)
        time.sleep(0.05)
        self.write(text)
        os.utime(self.p, ns=(st.st_atime_ns, st.st_mtime_ns))

    def test_fingerprint_hash_after_a_rewrite_with_the_mtime_put_back(self):
        from arx.ai import fingerprint
        _settled.start(self)
        self.write("#!/bin/sh\necho ok\n")
        h1 = fingerprint.content_hash(self.p)
        self.rewrite_keeping_size_and_mtime("#!/bin/sh\necho no\n")
        self.assertNotEqual(fingerprint.content_hash(self.p), h1)

    def test_fingerprint_hash_after_a_rewrite_in_the_same_tick(self):
        from arx.ai import fingerprint
        self.write("aaaa")
        h1 = fingerprint.content_hash(self.p)
        self.write("bbbb")  # sin dormir: puede caer en el mismo tic (en un kernel con HZ=100, casi seguro)
        self.assertNotEqual(fingerprint.content_hash(self.p), h1)

    def gate_sha(self):
        from arx.modules import gate
        fake = types.SimpleNamespace(_hashes=collections.OrderedDict(), _halfway=collections.OrderedDict())
        self.addCleanup(lambda: None)
        fd = os.open(self.p, os.O_RDONLY)
        try:
            return gate.Policy.sha256(fake, fd), fake
        finally:
            os.close(fd)

    def test_gate_hash_cache_is_not_inherited_by_a_rewrite(self):
        from arx.modules import gate
        _settled.start(self)
        self.write("#!/bin/sh\necho ok\n")
        h1, fake = self.gate_sha()
        self.assertEqual(len(fake._hashes), 1)
        self.rewrite_keeping_size_and_mtime("#!/bin/sh\necho no\n")
        fd = os.open(self.p, os.O_RDONLY)
        try:
            self.assertNotEqual(gate.Policy.sha256(fake, fd), h1)
        finally:
            os.close(fd)

    def test_gate_does_not_keep_the_hash_of_a_file_that_just_changed(self):
        self.write("aaaa")
        _h, fake = self.gate_sha()
        self.assertEqual(len(fake._hashes), 0)

    def test_static_analysis_is_redone_after_a_rewrite(self):
        from unittest import mock
        from arx.modules import sandbox
        _settled.start(self)
        sandbox._CACHE.clear()
        self.addCleanup(sandbox._CACHE.clear)
        self.write("#!/bin/sh\necho ok\n")
        calls = []
        with mock.patch.object(sandbox, "analyze", lambda exe, budget=None: calls.append(exe) or {"verdict": "clean"}):
            sandbox._analyze_cached(self.p)
            sandbox._analyze_cached(self.p)
            self.assertEqual(len(calls), 1)  # lo igual no se vuelve a analizar
            self.rewrite_keeping_size_and_mtime("#!/bin/sh\necho no\n")
            sandbox._analyze_cached(self.p)
        self.assertEqual(len(calls), 2)

    def test_a_watched_file_rewritten_in_the_same_tick_is_read_again(self):
        from arx.modules import integrity
        integrity.clear_cache()
        self.addCleanup(integrity.clear_cache)
        self.write("* * * * * root /bin/legit\n")
        s1 = integrity.cached_state(self.p, "cron")
        self.write("* * * * * root /tmp/evil\n")  # mismo tamaño, sin dormir
        s2 = integrity.cached_state(self.p, "cron")
        self.assertTrue(s1.get("sha") and s2.get("sha"))
        self.assertNotEqual(s1["sha"], s2["sha"])


class Generations(unittest.TestCase):
    def test_a_package_database_that_just_changed_has_no_generation(self):
        from unittest import mock
        from arx.modules import pkgdb
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        status = os.path.join(d, "status")
        with open(status, "w") as f:
            f.write("Package: a\n")
        with mock.patch.object(pkgdb, "STATUS", status), mock.patch.object(pkgdb, "UPDATES", os.path.join(d, "u")), \
                mock.patch.object(pkgdb, "DIVERSIONS", os.path.join(d, "div")):
            self.assertIsNone(pkgdb._dpkg_generation())  # dpkg acaba de escribir: nada se guarda aún
            with _settled.old_files():
                self.assertIsNotNone(pkgdb._dpkg_generation())


if __name__ == "__main__":
    unittest.main()
