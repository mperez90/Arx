"""statsig.settling: lo que se guarda por la firma de un fichero se decide al verla cambiar y una vez más cuando el
fichero se asienta; en reposo no se vuelve a leer nada.

Cada caché que decide algo con ella pasa por el mismo recorrido (`Caches.rounds`), con la firma puesta a mano: la misma
para los dos contenidos (lo que da un kernel cuando dos escrituras caen en el mismo tic de su reloj), y asentada o no
según el momento de la prueba. Así el resultado no depende del reloj del kernel donde corre la suite.
"""
import os

os.environ["ARX_LANG"] = "es"

import collections  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import (admins, aptchain, authsvc, bootlock, dnstunnel, guard, integrity, kcover,  # noqa: E402
                         kguard, kshield, privwatch, ransomware, response, selfprotect, sensors, sigma, statsig,
                         vitals, yara)
from arx.modules.response import accounts_lock  # noqa: E402


class Signature(unittest.TestCase):
    ST = types.SimpleNamespace(st_dev=1, st_ino=2, st_size=3, st_mtime_ns=4, st_ctime_ns=10 ** 18)

    def test_it_holds_while_recent_and_changes_once_when_it_settles(self):
        born, end = self.ST.st_ctime_ns, self.ST.st_ctime_ns + statsig.RACY_NS
        recent = [statsig.settling(self.ST, t) for t in (born, born + 1, end)]
        self.assertEqual(recent, [(1, 2, 3, 4, 10 ** 18, False)] * 3)
        later = [statsig.settling(self.ST, t) for t in (end + 1, end + 10 ** 15)]
        self.assertEqual(later, [(1, 2, 3, 4, 10 ** 18, True)] * 2)

    def test_a_clock_set_back_keeps_one_signature(self):
        back = [statsig.settling(self.ST, self.ST.st_ctime_ns - n * 10 ** 9) for n in (3600, 1800, 1)]
        self.assertEqual(len(set(back)), 1)

    def test_a_path(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "f")
        self.assertIsNone(statsig.settling_at(p))
        with open(p, "w") as f:
            f.write("x")
        st = os.stat(p)
        self.assertEqual(statsig.settling_at(p)[:5], (st.st_dev, st.st_ino, 1, st.st_mtime_ns, st.st_ctime_ns))

    def test_the_package_database(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "status")
        with open(p, "w") as f:
            f.write("x")
        written = os.stat(p).st_mtime_ns
        at = [written]
        with mock.patch.object(statsig, "_clock", lambda: at[0]):
            sigs = []
            for at[0] in (written, written + 1, written + statsig.RACY_NS + 1, written + 10 ** 15):
                sigs.append(kcover.pkgdb_signature((p, os.path.join(d, "no-esta"))))
        self.assertEqual(sigs[0], sigs[1])
        self.assertNotEqual(sigs[1], sigs[2])
        self.assertEqual(sigs[2], sigs[3])
        self.assertEqual(len(sigs[0]), 1)


class Caches(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.p = os.path.join(self.d, "f")
        self.settled = False
        self.patch(statsig, "settling", lambda st, now_ns=None: ("igual", self.settled))

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def memo(self, d: dict, fresh: dict | None = None):
        """Una caché de módulo, vacía durante la prueba y como estaba al acabar."""
        p = mock.patch.dict(d, fresh or {}, clear=fresh is None)
        p.start()
        self.addCleanup(p.stop)

    def write(self, text):
        with open(self.p, "wb") as f:
            f.write(text.encode())

    def rounds(self, read, one, other, first, second):
        """`read()` da `first` con el contenido `one` y `second` con `other` (del mismo tamaño)."""
        self.assertEqual(len(one), len(other))
        self.write(one)
        self.assertEqual(read(), first)
        self.write(other)
        self.assertEqual(read(), first)      # la misma firma, aún reciente: lo guardado
        self.settled = True
        self.assertEqual(read(), second)     # asentada: se decide otra vez
        self.write(one)
        self.assertEqual(read(), second)     # en reposo no se relee

    def content(self):
        with open(self.p) as f:
            return f.read()

    def test_who_administers(self):
        self.memo(admins._cache)
        self.patch(admins, "network_sources", lambda path=None: False)
        self.patch(admins, "_decide", lambda name, uid, use_sudo=True: self.content() == "si")
        self.rounds(lambda: admins.account_is_admin("ana", 1000), "no", "si", False, True)

    def test_where_the_accounts_come_from(self):
        self.memo(admins._nss_seen, {"sig": None})
        self.patch(admins, "HOMED", os.path.join(self.d, "no-esta"))
        self.rounds(lambda: admins.network_sources(self.p), "passwd: files\n", "passwd: sss  \n", False, True)

    def test_what_sudoers_includes(self):
        self.memo(admins._includes_seen, {"sig": None, "paths": ()})
        self.rounds(lambda: admins._includes([self.p]), "@include /a/uno\n", "@include /a/dos\n", ("/a/uno",),
                    ("/a/dos",))

    def test_the_accounts_of_the_kernel_guard(self):
        os.makedirs(os.path.join(self.d, "user.slice", "user-1000.slice"))
        self.patch(kguard.Accounts, "SOURCES", (self.p,))
        acc = kguard.Accounts(self.d, judge=lambda uid: self.content() == "si")
        self.rounds(lambda: (sorted(acc.refresh()[0]), sorted(acc.known)), "no", "si", ([], [1000]), ([1000], [1000]))

    def test_the_accounts_a_response_must_not_lock_out(self):
        accounts_lock._admin_cache.forget()
        self.addCleanup(accounts_lock._admin_cache.forget)
        self.patch(accounts_lock, "_ADMIN_SOURCES", (self.p, self.d))
        self.patch(accounts_lock, "_admin_accounts_now", lambda: {self.content()})
        self.rounds(accounts_lock._admin_accounts, "ana", "eva", {"ana"}, {"eva"})

    def test_who_sudoers_names(self):
        self.memo(guard._sudoers_cache, {"sig": None, "names": frozenset()})
        self.patch(guard, "_SUDOERS", (self.p,))
        self.rounds(guard._sudoers_names, "ana ALL=(ALL) ALL\n", "eva ALL=(ALL) ALL\n", frozenset({"ana"}),
                    frozenset({"eva"}))

    def test_the_accounts_for_the_gate(self):
        import pwd
        from arx.modules import gate
        me = pwd.getpwuid(0).pw_name
        self.memo(guard._gate_admins_state, {"at": -1e9, "sig": None, "base": set(), "seen": {}})
        self.patch(guard, "_ADMIN_FILES", (self.p,))
        self.patch(guard, "_is_admin_uid", lambda uid: False)
        self.patch(response, "_admin_accounts", lambda: {me} if self.content() == "si" else set())
        self.patch(gate, "write_admins", lambda found: sorted(found))
        self.rounds(lambda: guard._gate_admins_compute(100.0), "no", "si", [], [0])

    def test_the_local_accounts(self):
        self.memo(integrity._local_cache, {"sig": None, "rows": []})
        self.rounds(lambda: [r.pw_name for r in integrity.local_accounts(self.p)],
                    "ana:x:1:1::/h:/bin/sh\n", "eva:x:1:1::/h:/bin/sh\n", ["ana"], ["eva"])

    def test_the_web_accounts(self):
        self.memo(authsvc._web_users_mem, {"sig": None, "users": None})
        conf = os.path.join(self.d, "sitio.conf")
        with open(conf, "w") as f:
            f.write(f"auth_basic_user_file {self.p};\n")
        self.rounds(lambda: authsvc.web_users((conf,)), "ana:x\n", "eva:x\n", {"ana"}, {"eva"})

    def test_the_yara_rules(self):
        self.memo(yara._cache, {"sig": None, "rules": []})
        self.patch(yara, "files", lambda: [self.p])
        self.patch(yara, "parse", lambda text: [text])
        self.rounds(yara.load_rules, "uno", "dos", ["uno"], ["dos"])

    def test_the_sigma_rules(self):
        self.memo(sigma._cache, {"sig": None, "rules": []})
        self.p = os.path.join(self.d, "regla.yml")
        self.patch(statsig, "settling", lambda st, now_ns=None: (0, 0, st.st_size, 0, 0, self.settled))
        self.patch(sigma, "rules_dir", lambda: __import__("pathlib").Path(self.d))
        self.patch(sigma, "load_yaml", lambda text: text)
        self.patch(sigma, "Rule", lambda data, name: (name, data))
        self.rounds(sigma.load_rules, "uno", "dos", [("regla.yml", "uno")], [("regla.yml", "dos")])
        self.patch(sigma, "MAX_RULE_BYTES", 2)
        sigma._cache["sig"] = None
        self.assertEqual(sigma.load_rules(), [])      # la que pasa del tamaño no entra

    def test_the_search_suffixes(self):
        self.memo(dnstunnel._search, {"at": 0.0, "sig": None, "list": ()})
        self.patch(dnstunnel, "RESOLV_FILES", (self.p,))
        now = [1000.0]

        def read():
            now[0] += 61
            return dnstunnel.search_suffixes(now[0])
        self.rounds(read, "search uno.example\n", "search dos.example\n", ("uno.example",), ("dos.example",))

    def test_the_kubelet_of_its_package(self):
        import hashlib
        from arx.modules import pkgseal
        self.memo(vitals._kubelet_pkg, {"sig": None, "ok": False})
        self.patch(pkgseal, "origin", lambda name: "signed")
        self.patch(pkgseal, "manifest_ok", lambda pkg, path: True)
        info = os.path.join(self.d, "info")
        os.makedirs(info)
        with open(os.path.join(info, "kubelet.md5sums"), "w") as f:
            f.write(f"{hashlib.md5(b'uno').hexdigest()}  {self.p.lstrip('/')}\n")
        self.rounds(lambda: vitals.kubelet_package_file(self.p, status_path=info, info_dir=info), "uno", "dos", True,
                    False)

    def test_the_keys_of_a_keyring(self):
        self.memo(aptchain._keyring_cache)
        self.patch(aptchain.openpgp, "read_keyring", lambda data, want=None: [data.decode()])
        self.rounds(lambda: aptchain.keyring_certs(self.p), "uno", "dos", ["uno"], ["dos"])

    def test_the_signature_of_a_module(self):
        self.memo(bootlock._sig_cache)
        self.p += ".ko"
        magic = bootlock.SIG_MAGIC.decode()
        self.rounds(lambda: bootlock.module_signed(self.p), magic, "-" * len(magic), True, False)

    def test_which_program_is_the_ssh_client(self):
        self.memo(sensors._ssh_ids)
        ref = os.path.join(self.d, "ssh")
        with open(ref, "w") as f:
            f.write("uno")
        self.patch(sensors, "_SSH_BINARIES", (ref,))
        self.rounds(lambda: sensors.ssh_identity(self.p), "dos", "uno", None, "ssh")

    def test_a_program_that_is_no_longer_the_one_of_its_package(self):
        from arx.modules import provenance
        self.patch(provenance, "package_of", lambda path: "paquete")
        self.patch(provenance, "intact", lambda path, pkg: self.content() == "uno")
        watch = next(c for c in vars(ransomware).values()
                     if isinstance(c, type) and "_package_says_changed" in vars(c))
        w = watch.__new__(watch)
        w._pkg_budget = collections.deque(maxlen=8)
        self.rounds(lambda: w._package_says_changed(self.p), "uno", "dos", False, True)
        self.assertEqual(len(w._pkg_budget), 2)       # dos comprobaciones por cambio, no una por pregunta

    def test_a_setuid_program_accepted_on_the_spot(self):
        from arx.modules import provenance
        self.memo(privwatch._verify)
        self.memo(privwatch._verified)
        self.memo(privwatch._state, {"known_suid": set()})
        self.patch(provenance, "package_of", lambda path: "paquete")
        self.patch(provenance, "intact", lambda path, pkg: self.content() == "uno")

        def read():
            privwatch._queue_verify(self.p)
            asked = len(privwatch._verify)
            return asked, [f["kind"] for f in privwatch.verify_pending()]
        self.write("uno")
        self.assertEqual(read(), (1, []))
        self.write("dos")
        self.assertEqual(read(), (0, []))
        self.settled = True
        self.assertEqual(read(), (1, ["uid_elevation"]))
        self.assertEqual(read(), (0, []))

    def test_the_package_files_the_shield_lets_through(self):
        from arx.modules import pkgdb, provenance
        kshield._verified_memo.forget()
        self.addCleanup(kshield._verified_memo.forget)
        self.patch(pkgdb, "backend", lambda: "dpkg")
        self.patch(pkgdb, "generation", lambda: "g")
        self.patch(kshield, "_dpkg_owners", lambda paths: {p: "paquete" for p in paths})
        self.patch(provenance, "_intact_uncached", lambda path, pkg: self.content() == "uno")
        self.rounds(lambda: kshield.verified_files([self.p]), "uno", "dos", frozenset({self.p}), frozenset())

    def test_the_files_the_gate_watches(self):
        self.patch(selfprotect, "_watched_path", lambda key: self.p)
        self.write("{}")
        raw, sig = selfprotect._read_raw_sig(self.p)
        self.assertEqual(raw, b"{}")
        self.assertEqual((sig,), selfprotect._watch_sig("mode"))        # lo adoptado y lo que mira el vigilante
        self.settled = True
        self.assertNotEqual((sig,), selfprotect._watch_sig("mode"))     # asentado: se vuelve a leer
        self.assertEqual(selfprotect._watch_sig("mode"), selfprotect._watch_sig("mode"))


if __name__ == "__main__":
    unittest.main()
