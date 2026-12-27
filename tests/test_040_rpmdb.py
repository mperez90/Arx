"""v0.1.0 · fase 4 · W9: la base de rpm leída directamente (cabeceras y rpmdb.sqlite).
Corre con:  python -m unittest discover -s tests
Las cabeceras se construyen aquí con el formato de rpm; lab/rpm-lab.sh lo contrasta con `rpm` en Rocky 9.
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import sqlite3  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import rpmdb  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

T = rpmdb.TAG


def header(tags: dict) -> bytes:
    """Una cabecera de rpm (sin la marca de 8 bytes, como en la base) con esas etiquetas: {tag: (tipo, valor)}."""
    index, data = [], b""
    for tag, (typ, value) in tags.items():
        if typ in (rpmdb.INT64, rpmdb.INT32, rpmdb.INT16):
            size = {rpmdb.INT64: 8, rpmdb.INT32: 4, rpmdb.INT16: 2}[typ]
            while len(data) % size:
                data += b"\0"
            off = len(data)
            vals = value if isinstance(value, list) else [value]
            data += struct.pack(f">{len(vals)}{ {8: 'Q', 4: 'I', 2: 'H'}[size] }", *vals)
            count = len(vals)
        elif typ == rpmdb.STRING:
            off = len(data)
            data += value.encode() + b"\0"
            count = 1
        elif typ == rpmdb.STRING_ARRAY:
            off = len(data)
            data += b"".join(v.encode() + b"\0" for v in value)
            count = len(value)
        elif typ == rpmdb.BIN:
            off = len(data)
            data += value
            count = len(value)
        index.append(struct.pack(">iiii", tag, typ, off, count))
    return struct.pack(">ii", len(index), len(data)) + b"".join(index) + data


def pgp_v4_sig(keyid: bytes) -> bytes:
    hashed = bytes([5, 2]) + b"\0\0\0\0"                     # subpaquete 2: fecha
    unhashed = bytes([9, 16]) + keyid                         # subpaquete 16: id del emisor
    body = bytes([4, 0, 1, 8]) + struct.pack(">H", len(hashed)) + hashed + struct.pack(">H", len(unhashed)) \
        + unhashed + b"\xab\xcd" + b"\0\x08\x01"
    return bytes([0xC2, len(body)]) + body


def package(name, version, files, *, epoch=None, config=(), keyid=None, scripts=None, arch="x86_64",
            vflags=None, long_sizes=False, provides=None, installtime=None):
    dirs = sorted({os.path.dirname(f) + "/" for f, _ in files})
    tags = {
        T["NAME"]: (rpmdb.STRING, name), T["VERSION"]: (rpmdb.STRING, version), T["RELEASE"]: (rpmdb.STRING, "1.el9"),
        T["ARCH"]: (rpmdb.STRING, arch), T["SOURCERPM"]: (rpmdb.STRING, f"{name}-{version}-1.el9.src.rpm"),
        T["BASENAMES"]: (rpmdb.STRING_ARRAY, [os.path.basename(f) for f, _ in files]),
        T["DIRNAMES"]: (rpmdb.STRING_ARRAY, dirs),
        T["DIRINDEXES"]: (rpmdb.INT32, [dirs.index(os.path.dirname(f) + "/") for f, _ in files]),
        T["FILEMODES"]: (rpmdb.INT16, [0o100755] * len(files)),
        **({T["LONGFILESIZES"]: (rpmdb.INT64, [len(c) for _, c in files])} if long_sizes else
           {T["FILESIZES"]: (rpmdb.INT32, [len(c) for _, c in files])}),
        T["FILEFLAGS"]: (rpmdb.INT32, [rpmdb.FILE_CONFIG if f in config else 0 for f, _ in files]),
        T["FILEDIGESTS"]: (rpmdb.STRING_ARRAY, [hashlib.sha256(c).hexdigest() for _, c in files]),
        T["FILELINKTOS"]: (rpmdb.STRING_ARRAY, [""] * len(files)),
        T["FILEDIGESTALGO"]: (rpmdb.INT32, 8),
    }
    if epoch:
        tags[T["EPOCH"]] = (rpmdb.INT32, epoch)
    if vflags is not None:
        tags[T["FILEVERIFYFLAGS"]] = (rpmdb.INT32, [vflags.get(f, -1) & 0xFFFFFFFF for f, _ in files])
    if provides:
        tags[T["PROVIDENAME"]] = (rpmdb.STRING_ARRAY, [k for k, _ in provides])
        tags[T["PROVIDEVERSION"]] = (rpmdb.STRING_ARRAY, [v for _, v in provides])
    if installtime:
        tags[T["INSTALLTIME"]] = (rpmdb.INT32, installtime)
    if keyid:
        tags[T["RSAHEADER"]] = (rpmdb.BIN, pgp_v4_sig(keyid))
    for phase, text in (scripts or {}).items():
        tags[T[phase.upper()]] = (rpmdb.STRING, text)
    return header(tags)


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.root = d
        self.dbfile = os.path.join(d, "rpmdb.sqlite")
        con = sqlite3.connect(self.dbfile)
        con.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)")
        con.execute("CREATE TABLE Basenames (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL)")
        con.execute("CREATE TABLE Name (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL)")
        con.execute("CREATE TABLE Providename (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL)")
        con.commit()
        con.close()
        self.files = {}

    def install(self, name, version, files, **kw):
        files = [(p, c) for p, c in files]
        for p, c in files:
            full = self.root + p
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as f:
                f.write(c)
        con = sqlite3.connect(self.dbfile)
        cur = con.execute("INSERT INTO Packages (blob) VALUES (?)", (package(name, version, files, **kw),))
        hnum = cur.lastrowid
        for i, (p, _) in enumerate(files):
            con.execute("INSERT INTO Basenames VALUES (?, ?, ?)", (os.path.basename(p), hnum, i))
        con.execute("INSERT INTO Name VALUES (?, ?, 0)", (name, hnum))
        for i, (cap, _v) in enumerate(kw.get("provides") or ()):
            con.execute("INSERT INTO Providename VALUES (?, ?, ?)", (cap, hnum, i))
        con.commit()
        con.close()


class Headers(Base):
    def test_fields_and_files(self):
        h = rpmdb.Header(package("nginx", "1.24.0", [("/usr/sbin/nginx", b"bin"), ("/etc/nginx/nginx.conf", b"c")],
                                 epoch=2, config=("/etc/nginx/nginx.conf",)))
        self.assertEqual((h.name, h.evr(), h.str("ARCH")), ("nginx", "2:1.24.0-1.el9", "x86_64"))
        files = {f.path: f for f in h.files()}
        self.assertEqual(set(files), {"/usr/sbin/nginx", "/etc/nginx/nginx.conf"})
        self.assertTrue(files["/etc/nginx/nginx.conf"].flags & rpmdb.FILE_CONFIG)
        self.assertEqual(h.digest_algo(), "sha256")

    def test_the_signer_key_id_comes_from_the_header_signature(self):
        kid = bytes.fromhex("702d426d350d275d")                 # el id de la llave de Rocky 9
        h = rpmdb.Header(package("bash", "5.1.8", [("/usr/bin/bash", b"x")], keyid=kid))
        self.assertEqual(h.signer(), "702d426d350d275d")
        self.assertIsNone(rpmdb.Header(package("x", "1", [("/x", b"x")])).signer())

    def test_a_malformed_header_never_crashes_and_never_reads_out_of_bounds(self):
        good = package("x", "1", [("/usr/bin/x", b"x")])
        for bad in (b"", b"\0\0\0\x05\0\0\0\x01", good[:20], good[:8] + b"\xff" * (len(good) - 8)):
            try:
                h = rpmdb.Header(bad)
                h.files()
                h.name
            except rpmdb.HeaderError:
                pass

    def test_scripts(self):
        h = rpmdb.Header(package("x", "1", [("/x", b"x")], scripts={"postin": "/sbin/ldconfig"}))
        self.assertEqual(h.scripts(), {"postin": "/sbin/ldconfig"})


class Database(Base):
    def setUp(self):
        super().setUp()
        self.install("bash", "5.1.8", [("/usr/bin/bash", b"bash binary")])
        self.install("openssh-server", "8.7p1", [("/usr/sbin/sshd", b"sshd"), ("/etc/ssh/sshd_config", b"conf")],
                     config=("/etc/ssh/sshd_config",))
        self.db = rpmdb.Db(self.dbfile)

    def test_inventory(self):
        names = sorted(p[0] for p in self.db.packages())
        self.assertEqual(names, ["bash", "openssh-server"])

    def test_owners_by_the_basename_index(self):
        got = self.db.owners(["/usr/sbin/sshd", "/usr/bin/bash", "/tmp/nadie", "/other/dir/sshd"])
        self.assertEqual(got, {"/usr/sbin/sshd": "openssh-server", "/usr/bin/bash": "bash", "/tmp/nadie": None,
                               "/other/dir/sshd": None})

    def test_verify_like_rpm_V(self):
        h = self.db.header_of("openssh-server")
        self.assertEqual(rpmdb.verify(h, root=self.root), ([], []))
        with open(self.root + "/usr/sbin/sshd", "wb") as f:
            f.write(b"troyano")
        with open(self.root + "/etc/ssh/sshd_config", "wb") as f:
            f.write(b"PermitRootLogin yes")                      # %config: lo cambia su dueño
        self.assertEqual(rpmdb.verify(h, root=self.root), (["/usr/sbin/sshd"], []))
        os.unlink(self.root + "/usr/sbin/sshd")
        self.assertEqual(rpmdb.verify(h, root=self.root), ([], ["/usr/sbin/sshd"]))

    def test_a_changed_database_is_read_again(self):
        self.db.packages()
        self.install("nginx", "1.24", [("/usr/sbin/nginx", b"n")])
        self.assertIn("nginx", [p[0] for p in self.db.packages()])

    def test_no_database_is_no_answer_never_no_packages(self):
        with self.assertRaises(rpmdb.NoAnswer):
            rpmdb.Db(os.path.join(self.root, "missing.sqlite")).packages()


class _ReviewOfW9Base(Base):
    def setUp(self):
        super().setUp()
        import tempfile
        from unittest import mock

        from arx.modules import rpmtrust
        self.rt = rpmtrust
        self.mock = mock
        # su propio estado (rpmtrust lee las anclas de pkgseal en state_dir): no el que haya dejado otra prueba
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "state"),
                                           "ARX_CONFIG_DIR": os.path.join(d, "cfg")})
        env.start()
        self.addCleanup(env.stop)

    def db(self):
        db = rpmdb.Db(self.dbfile)
        p = self.mock.patch.object(rpmdb, "db", lambda: db)
        p.start()
        self.addCleanup(p.stop)
        return db


class ReviewOfW9(_ReviewOfW9Base):
    """Lo que encontró `/code-review high` de W9 en el lector de rpm y en rpmtrust."""

    def test_verify_respects_what_the_package_does_not_promise(self):
        """%verify(not md5 size mtime): selinux-policy-targeted rehace esos ficheros al usarse; rpm -V no los mira."""
        self.install("selinux-policy-targeted", "38.1", [("/etc/selinux/targeted/policy/policy.33", b"orig"),
                                                         ("/usr/bin/semodule", b"bin")],
                     vflags={"/etc/selinux/targeted/policy/policy.33": ~(rpmdb.VERIFY_DIGEST | rpmdb.VERIFY_SIZE)})
        with open(self.root + "/etc/selinux/targeted/policy/policy.33", "wb") as f:
            f.write(b"rebuilt by semodule, longer")
        h = self.db().header_of("selinux-policy-targeted")
        self.assertEqual(rpmdb.verify(h, root=self.root), ([], []))
        with open(self.root + "/usr/bin/semodule", "wb") as f:
            f.write(b"evl")
        self.assertEqual(rpmdb.verify(h, root=self.root), (["/usr/bin/semodule"], []))

    def test_long_file_sizes_are_read(self):
        self.install("big", "1", [("/usr/share/big/data", b"0123456789")], long_sizes=True)
        h = self.db().header_of("big")
        self.assertEqual(h.files()[0].size, 10)
        self.assertEqual(rpmdb.verify(h, root=self.root), ([], []))

    def test_a_digest_that_cannot_be_computed_is_unprovable_not_changed(self):
        self.install("tool", "1", [("/usr/bin/tool", b"x")])
        h = self.db().header_of("tool")
        with self.mock.patch.object(rpmdb, "_digest", lambda path, algo: None):  # md5 en FIPS, una lectura fallida
            self.assertEqual(rpmdb.verify(h, root=self.root), ([], []))

    def test_two_kernels_each_file_against_its_own_version(self):
        self.install("kernel-core", "5.14.0-1", [("/lib/modules/5.14.0-1/vmlinuz", b"old")], installtime=1000)
        self.install("kernel-core", "5.14.0-2", [("/lib/modules/5.14.0-2/vmlinuz", b"new")], installtime=2000)
        self.db()
        variants = lambda p: [self.root + p, p]  # noqa: E731
        # 0.1.2 · lim-confianza (L3-1): solo se creen los digests de una cabecera con la firma comprobada; esta prueba
        # es de los digests por versión (las cabeceras de prueba no van firmadas: la firma se prueba en
        # test_0112_lim_confianza_manifiestos)
        signed = self.mock.patch.object(self.rt, "header_verified", lambda h, certs=None: True)
        signed.start()
        self.addCleanup(signed.stop)
        with self.mock.patch.object(rpmdb, "_digest", lambda path, algo: rpmdb.hashlib.sha256(
                open(self.root + path if not path.startswith(self.root) else path, "rb").read()).hexdigest()):
            self.assertTrue(self.rt.intact("/lib/modules/5.14.0-2/vmlinuz", "kernel-core", variants))
            self.assertTrue(self.rt.intact("/lib/modules/5.14.0-1/vmlinuz", "kernel-core", variants))
        self.assertEqual(self.rt.verify_package("kernel-core", root=self.root), ([], []))
        self.assertEqual(self.rt.installed_at("kernel-core").timestamp(), 2000)

    def test_every_installed_version_has_to_be_signed(self):
        kid = bytes.fromhex("702d426d350d275d")
        self.install("kernel-core", "1", [("/boot/a", b"a")], keyid=kid)
        self.install("kernel-core", "2", [("/boot/b", b"b")])  # una versión sin firma
        self.db()
        with self.mock.patch.object(self.rt, "repo_keys", lambda: {kid.hex(): ["baseos"]}), \
                self.mock.patch.object(self.rt, "imported_keys", lambda db=None: {kid.hex()[-8:]}):
            ok, why = self.rt.signed_origin("kernel-core")
        self.assertFalse(ok, why)

    def test_no_answer_from_the_database_is_unknown_never_an_exception(self):
        self.install("tool", "1", [("/usr/bin/tool", b"x")])
        db = self.db()
        with self.mock.patch.object(db, "headers_of", side_effect=rpmdb.NoAnswer("locked")):
            self.assertIsNone(self.rt.verify_package("tool"))
            self.assertIsNone(self.rt.intact("/usr/bin/tool", "tool"))
            self.assertEqual(self.rt.scripts("tool"), {})
            self.assertFalse(self.rt.signed_origin("tool")[0])

    def test_dnf_variables_in_gpgkey_are_expanded(self):
        """Fedora: RPM-GPG-KEY-fedora-$releasever-$basearch; EPEL: RPM-GPG-KEY-EPEL-$releasever_major."""
        self.install("fedora-release-common", "41", [("/etc/fedora-release", b"x")],
                     provides=[("system-release(releasever)", "41"), ("fedora-release", "41")])
        self.db()
        with self.mock.patch.object(self.rt.os, "uname", lambda: type("U", (), {"machine": "aarch64"})()), \
                self.mock.patch.object(self.rt, "DNF_VAR_DIRS", ()):
            v = self.rt.dnf_vars()
        self.assertEqual((v["releasever"], v["releasever_major"], v["basearch"]), ("41", "41", "aarch64"))
        got = self.rt._key_files("file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch "
                                 "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-${releasever_major} "
                                 "file:///etc/pki/$unknown/key https://x/key", v)
        self.assertEqual(got, ["/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-41-aarch64", "/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-41"])


class ReviewOfW9Manager(_ReviewOfW9Base):
    def test_the_package_manager_is_known_by_what_it_runs_not_its_name(self):
        from arx.modules import procring
        procs = {10: ("/usr/bin/rpm", ["rpm", "-i"]), 11: ("/usr/bin/dnf5", ["dnf5", "upgrade"]),
                 12: ("/usr/bin/python3.9", ["/usr/bin/python3", "-s", "/usr/bin/dnf", "upgrade"]),
                 13: ("/usr/bin/python3.9", ["/usr/bin/python3", "/root/dnf"]),       # un script llamado dnf
                 14: ("/usr/bin/bash", ["/bin/bash", "/usr/bin/dnf"])}
        with self.mock.patch.object(procring, "_exe", lambda pid: procs.get(pid, ("",))[0]), \
                self.mock.patch.object(procring, "_argv", lambda pid: procs.get(pid, ("", []))[1]):
            self.assertEqual([procring.package_manager(p) for p in (10, 11, 12, 13, 14, 1, "x")],
                             [True, True, True, False, False, False, False])


class RpmdbCost(Base):
    """Rocky 9: 134 systemctl por minuto. sqlite hace un fchown del WAL al abrir la base como root: su ctime cambiaba
    en cada lectura, la generación también y ninguna caché de la procedencia acertaba."""

    def setUp(self):
        super().setUp()
        import _settled
        _settled.start(self)
        self.install("bash", "5.1.8", [("/usr/bin/bash", b"b")])

    def test_a_ctime_only_change_keeps_the_generation(self):
        wal = self.dbfile + "-wal"
        open(wal, "w").close()
        st = os.stat(wal)
        g1 = rpmdb.generation(self.dbfile)
        os.utime(wal, ns=(st.st_atime_ns, st.st_mtime_ns))  # solo el ctime se mueve (como el fchown de sqlite)
        self.assertEqual(rpmdb.generation(self.dbfile), g1)
        os.utime(wal, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))  # rpm escribió
        self.assertNotEqual(rpmdb.generation(self.dbfile), g1)

    def test_one_connection_while_the_database_does_not_change(self):
        from unittest import mock
        db = rpmdb.Db(self.dbfile)
        real, opened = rpmdb._connect, []
        with mock.patch.object(rpmdb, "_connect", lambda p: opened.append(p) or real(p)):
            for _ in range(5):
                db.packages()
                db.owners(["/usr/bin/bash"])
            self.assertEqual(len(opened), 1)
            st = os.stat(self.dbfile)
            os.utime(self.dbfile, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
            db.packages()
        self.assertEqual(len(opened), 2)

    def test_the_official_copy_is_checked_under_a_fixed_name(self):
        """Revisión de seguridad de W9: el nombre del .rpm lo pone el repositorio y sale en la salida de rpmkeys."""
        from arx.modules import rpmtrust
        work = os.path.join(self.root, "work")
        os.mkdir(work)
        seen = []

        def run(cwd, argv):
            if argv[0] == "dnf":
                open(os.path.join(cwd, "x signatures OK.rpm"), "wb").close()
                return 0, ""
            seen.append(argv[-1])
            return 1, f"{argv[-1]}: digests SIGNATURES NOT OK"
        self.assertIsNone(rpmtrust.official_copy("bash", "5.1.8-1.el9", "x86_64", work, run))
        self.assertEqual(seen, [os.path.join(work, "official.rpm")])


class Multilib(Base):
    """El mismo nombre instalado dos veces (x86_64 e i686): la comparación con el repositorio baja la arquitectura que
    está instalada, nunca la primera que dnf encuentre."""

    def setUp(self):
        super().setUp()
        from unittest import mock

        from arx.modules import trust
        self.trust = trust
        self.install("glibc", "2.34", [("/usr/lib64/libc.so.6", b"64")])
        self.install("glibc", "2.34", [("/usr/lib/libc.so.6", b"32")], arch="i686")
        self.install("bash", "5.1.8", [("/usr/bin/bash", b"b")])
        db = rpmdb.Db(self.dbfile)
        p = mock.patch.object(rpmdb, "db", lambda: db)
        p.start()
        self.addCleanup(p.stop)

    def test_every_header_of_a_name(self):
        self.assertEqual(sorted(h.str("ARCH") for h in rpmdb.db().headers_of("glibc")), ["i686", "x86_64"])
        self.assertEqual(rpmdb.db().header_of("bash").str("ARCH"), "x86_64")
        self.assertEqual(rpmdb.db().headers_of("nadie"), [])

    def test_the_installed_architecture_or_none_when_it_is_ambiguous(self):
        self.assertEqual(self.trust._rpm_installed_arch("bash", "5.1.8-1.el9"), "x86_64")
        self.assertIsNone(self.trust._rpm_installed_arch("glibc", "2.34-1.el9"))   # dos: no se adivina
        self.assertIsNone(self.trust._rpm_installed_arch("bash", "9.9-1.el9"))     # esa versión no está

    def test_what_would_be_an_option_to_dnf_is_never_asked(self):
        from unittest import mock
        with mock.patch.object(runcmd, "tool", lambda name: "/usr/bin/dnf"), \
                mock.patch.object(self.trust, "_run_in", side_effect=AssertionError("no debe bajar nada")):
            for f in ({"package": "--installroot=/tmp/x", "version": "1-1", "arch": "x86_64"},
                      {"package": "bash", "version": "--setopt=x=1", "arch": "x86_64"},
                      {"package": "bash", "version": "5.1.8-1.el9", "arch": "x86_64 --nogpgcheck"}):
                self.assertEqual(self.trust._rpm_repository_copy(f)["result"], "unknown", f)

    def test_without_an_architecture_nothing_is_downloaded(self):
        from unittest import mock
        with mock.patch.object(runcmd, "tool", lambda name: "/usr/bin/dnf"), \
                mock.patch.object(self.trust, "_run_in", side_effect=AssertionError("no debe bajar nada")):
            c = self.trust._rpm_repository_copy({"package": "glibc", "version": "2.34-1.el9"})
        self.assertEqual(c["result"], "unknown")


class PkgdbOnRpm(Base):
    """pkgdb (la puerta única de los consumidores) sobre rpm: misma API, misma caché por generación."""

    def setUp(self):
        super().setUp()
        from unittest import mock

        from arx.modules import pkgdb
        self.pkgdb = pkgdb
        self.install("openssh-server", "8.7p1", [("/usr/sbin/sshd", b"sshd")])
        db = rpmdb.Db(self.dbfile)
        for p in (mock.patch.object(pkgdb, "backend", lambda: "rpm"),
                  mock.patch.object(rpmdb, "db", lambda: db),
                  mock.patch.object(rpmdb, "generation", lambda path=None: str(os.stat(self.dbfile).st_mtime_ns))):
            p.start()
            self.addCleanup(p.stop)
        pkgdb.clear()
        self.addCleanup(pkgdb.clear)

    def test_inventory_and_owners_through_pkgdb(self):
        inv = self.pkgdb.versions()
        p = inv.get("openssh-server")
        self.assertEqual((p.version, p.source, p.source_version), ("8.7p1-1.el9", "openssh-server", "8.7p1-1.el9"))
        self.assertEqual(self.pkgdb.owner("/usr/sbin/sshd"), "openssh-server")
        self.assertIsNone(self.pkgdb.owner("/tmp/x"))

    def test_source_names(self):
        from arx.modules import pkgdb
        self.assertEqual(pkgdb._rpm_source("openssh-8.7p1-38.el9.src.rpm", "openssh-server", "x"),
                         ("openssh", "8.7p1-38.el9"))
        self.assertEqual(pkgdb._rpm_source("", "a", "1-1"), ("a", "1-1"))


class Keys(unittest.TestCase):
    """Las llaves de los repositorios: el id de la llave de Rocky 9 sale de su bloque público."""

    def test_key_ids_from_a_public_key_block(self):
        from arx.modules import rpmtrust
        # clave v4 mínima: paquete 6 (versión 4, fecha, algoritmo 1 RSA, n y e cortos)
        body = bytes([4]) + b"\0\0\0\0" + bytes([1]) + b"\0\x08\xff" + b"\0\x02\x03"
        pkt = bytes([0xC6, len(body)]) + body
        expect = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()[-8:].hex()
        self.assertEqual(rpmtrust.keyids(pkt), {expect})
        import base64
        armored = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(pkt).decode()
                   + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n")
        self.assertEqual(rpmtrust.keyids(rpmtrust._dearmor(armored)), {expect})

    def test_the_repositories_dnf_sees(self):
        from arx.modules import rpmtrust
        with tempfile.TemporaryDirectory() as d:
            for rel, text in {
                    "dnf.conf": "[main]\ngpgcheck=0\n[in-conf]\ngpgcheck=1\nbaseurl=x\n",
                    "etc/a.repo": "[one]\ngpgcheck=1\ngpgkey=file://%s/key\n[off]\nenabled=0\n[plain]\nname=x\n",
                    "etc/bad.repo": "sin cabecera\n",
                    "distro/a.repo": "[one]\ngpgcheck=0\n[lab-$v]\ngpgcheck=True\n",
                    "usr/fedora.repo": "[fedora]\ngpgcheck=1\ngpgkey=file://%s/key-$v\n[testing]\nenabled=0\ngpgcheck=1\n",
                    "over/1.repo": "[lab-*]\ngpgcheck=0\n", "over/2.repo": "[test*]\nenabled=1\n",
                    "usrover/2.repo": "[fedora]\nenabled=0\n", "vars/v": "9\n", "key": "", "key-9": ""}.items():
                p = os.path.join(d, rel)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text.replace("%s", d))
            with open(f"{d}/etc/a.repo", "ab") as f:      # un nombre en latin-1 no quita las claves de ese fichero
                f.write(b"[latin]\nname=Espa\xf1a\ngpgcheck=1\n")
            with mock.patch.object(rpmtrust, "DNF_CONF", (f"{d}/dnf.conf",)), \
                    mock.patch.object(rpmtrust, "REPO_DIRS", (f"{d}/etc", f"{d}/distro", f"{d}/usr")), \
                    mock.patch.object(rpmtrust, "OVERRIDE_DIRS", (f"{d}/over", f"{d}/usrover")), \
                    mock.patch.object(rpmtrust, "DNF_VAR_DIRS", (f"{d}/vars",)):
                self.assertEqual({r["id"]: r["checked"] for r in rpmtrust.enabled_repos()},
                                 {"in-conf": True, "one": True, "plain": False, "lab-9": False, "fedora": True, "testing": True,
                                  "latin": True})
                self.assertIsNotNone(rpmtrust._ini(f"{d}/missing"))
                self.assertEqual(rpmtrust.repo_key_files(), [f"{d}/key", f"{d}/key-9"])
                self.assertEqual([r["what"].split("]")[0] + "]" for r in rpmtrust.unsigned_repos()], ["[plain]", "[lab-9]"])


class DnfWindows(unittest.TestCase):
    """pkgtx en un host rpm: las ventanas de transacción salen de dnf.rpm.log (formato real de Rocky 9)."""

    LOG = """2026-12-08T00:34:01-0500 INFO --- logging initialized ---
2026-12-08T00:34:15-0500 SUBDEBUG Reinstall: sudo-1.9.17p2-4.el9_9.3.aarch64
2026-12-08T00:34:15-0500 SUBDEBUG Reinstall: openssh-server-9.9p1-16.el9_9.rocky.0.1.aarch64
2026-12-08T00:34:16-0500 SUBDEBUG Reinstalled: sudo-1.9.17p2-4.el9_9.3.aarch64
2026-12-08T00:34:17-0500 SUBDEBUG Reinstalled: openssh-server-9.9p1-16.el9_9.rocky.0.1.aarch64
2026-12-08T00:34:30-0500 INFO --- logging initialized ---
2026-12-08T00:34:33-0500 SUBDEBUG Installed: tree-1.8.0-10.el9.aarch64
2026-12-08T00:35:00-0500 SUBDEBUG Upgrade: nftables-1:1.0.9-10.el9_8.aarch64
"""

    def test_windows_from_the_dnf_log(self):
        from arx.modules import pkgtx
        w = pkgtx._parse_dnf(self.LOG.splitlines())
        sudo = w["sudo"][0]
        self.assertEqual((sudo["ver"], sudo["t1"] - sudo["t0"]), ("1.9.17p2-4.el9_9.3", 15.0))
        self.assertEqual(w["openssh-server"][0]["ver"], "9.9p1-16.el9_9.rocky.0.1")
        tree = w["tree"][0]
        self.assertEqual(tree["t1"] - tree["t0"], 3.0)       # sin línea de inicio: desde el arranque de ese dnf
        self.assertIsNone(w["nftables"][0]["t1"])             # aún abierta: el evento espera a que cierre
        self.assertEqual(w["nftables"][0]["ver"], "1.0.9-10.el9_8")

    def test_nevra(self):
        from arx.modules import pkgtx
        self.assertEqual(pkgtx._nevra("python3.11-libs-3.11.13-10.el9_8.aarch64"),
                         ("python3.11-libs", "3.11.13-10.el9_8"))
        self.assertIsNone(pkgtx._nevra("basura"))

    def test_an_rpm_scriptlet_is_proven_ancestry(self):
        from unittest import mock

        from arx.modules import procring
        procring.clear()
        self.addCleanup(procring.clear)
        procs = {200: (100, 7, "/usr/bin/sh", ["/bin/sh", "/var/tmp/rpm-tmp.Ab12Cd", "2"], "sh"),
                 100: (1, 5, "/usr/bin/python3.9", ["/usr/bin/python3", "/usr/bin/dnf"], "dnf"),
                 300: (200, 9, "/usr/bin/chmod", ["chmod", "0440", "/etc/sudoers"], "chmod")}
        with mock.patch.object(procring, "_stat", lambda pid: procs[pid][:2] if pid in procs else None), \
                mock.patch.object(procring, "_exe", lambda pid: procs.get(pid, (0, 0, ""))[2]), \
                mock.patch.object(procring, "_argv", lambda pid: procs.get(pid, (0, 0, "", []))[3]), \
                mock.patch.object(procring, "_comm", lambda pid: procs.get(pid, (0, 0, "", [], ""))[4]):
            procring.observe_exec(200, now=1000.0)
            procring.observe_exec(300, now=1000.1)
        got = procring.ancestry(300, 200, 1000.2)
        # rpm no dice de qué paquete es el scriptlet; sí qué proceso hizo la transacción (lo liga a su ventana)
        self.assertEqual(got, {"package": "", "script": "/var/tmp/rpm-tmp.Ab12Cd", "manager": 100})


ROCKY_OPS = [  # tal como los dejó rpm-plugin-audit en Rocky 9 (dos paquetes de una transacción: la misma hora, al cerrar)
    'type=SOFTWARE_UPDATE msg=audit(1796707079.345:384): pid=5036 uid=0 auid=4294967295 ses=4294967295 '
    'subj=system_u:system_r:rpm_t:s0 msg=\'op=install sw="fuse3-libs-3.10.2-9.el9.aarch64" sw_type=rpm key_enforce=0 '
    'gpg_res=1 root_dir="/" comm="dnf" exe="/usr/bin/python3.9" hostname=? addr=? terminal=? res=success\''
    'UID="root" AUID="unset"',
    'type=SOFTWARE_UPDATE msg=audit(1796707079.345:385): pid=5036 uid=0 auid=1000 ses=3 '
    'subj=system_u:system_r:rpm_t:s0 msg=\'op=update sw="openssh-server-9.9p1-16.el9_9.rocky.0.1.aarch64" sw_type=rpm '
    'key_enforce=0 gpg_res=1 root_dir="/" comm="dnf" exe="/usr/bin/python3.9" hostname=? addr=? terminal=? '
    'res=success\'UID="root" AUID="mpz"',
    'type=SOFTWARE_UPDATE msg=audit(1796707080.000:390): pid=6000 uid=0 auid=0 ses=1 '
    'msg=\'op=install sw="imagepkg-1-1.noarch" sw_type=rpm key_enforce=0 gpg_res=0 root_dir="/mnt/image" comm="dnf" '
    'res=success\'',                                    # otra raíz: no es este host
    'type=SOFTWARE_UPDATE msg=audit(1796707081.000:391): pid=6001 uid=0 auid=0 ses=1 '
    'msg=\'op=install sw="broken-1-1.noarch" sw_type=rpm key_enforce=0 gpg_res=1 root_dir="/" comm="rpm" '
    'res=failed\'',                                     # falló: no instaló nada
]


class RpmAuditOps(unittest.TestCase):
    """W9: dnf5 (Fedora 41+) no escribe dnf.rpm.log. Las transacciones salen del plugin de auditoría de rpm."""

    def setUp(self):
        from unittest import mock
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        import tempfile
        from unittest import mock
        from arx.modules import pkgdb, pkgtx
        self.t = pkgtx
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
        pkgtx.clear_cache()
        self.addCleanup(pkgtx.clear_cache)
        import time as real_time

        class DataClock:
            """El reloj de los datos de la prueba: sus líneas son del 2026-12-08 y las operaciones se guardan
            RPM_OPS_TTL_S; con el reloj de verdad, pasado ese plazo ya no estarían."""

            def __getattr__(self, name):
                return getattr(real_time, name)

            def time(self):
                return 1796707200.0

        for obj, name, value in ((pkgdb, "backend", lambda: "rpm"), (pkgtx, "DNF_LOGS", ()),
                                 (pkgtx, "time", DataClock())):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_operations_of_this_host_that_worked(self):
        self.assertTrue(self.t.note_rpm_ops(ROCKY_OPS))
        ops = [(o["name"], o["ver"], o["op"], o["pid"], o["gpg"], o["auid"]) for o in self.t._load_ops()]
        self.assertEqual(ops, [("fuse3-libs", "3.10.2-9.el9", "install", 5036, "1", "4294967295"),
                               ("openssh-server", "9.9p1-16.el9_9.rocky.0.1", "update", 5036, "1", "1000")])
        self.assertFalse(self.t.note_rpm_ops(ROCKY_OPS))  # la misma línea dos veces es una
        self.t.clear_cache()
        self.assertEqual(len(self.t._load_ops()), 2)      # sobreviven al reinicio de Arx

    def test_linked_by_pid_the_window_is_half_an_hour_without_it_five_minutes(self):
        self.t.note_rpm_ops(ROCKY_OPS)
        end = 1796707079.345
        self.assertIsNotNone(self.t.transaction("openssh-server", end - 1500, pids={5036}))
        self.assertIsNone(self.t.transaction("openssh-server", end - 1500, pids={4242}))
        self.assertIsNone(self.t.transaction("openssh-server", end - 1500))
        self.assertIsNotNone(self.t.transaction("openssh-server", end - 200))
        self.assertIsNone(self.t.transaction("openssh-server", end + 5))

    def test_the_audit_reader_hands_them_over(self):
        from unittest import mock
        from arx.modules import sensors
        got = []
        with mock.patch.object(self.t, "note_rpm_ops", lambda lines: got.extend(lines) or True):
            log = os.path.join(os.environ["ARX_STATE_DIR"], "audit.log")
            os.makedirs(os.path.dirname(log), exist_ok=True)
            open(log, "w").close()
            with mock.patch.object(sensors, "_audit_log_path", lambda: log), \
                    mock.patch.object(sensors.time, "time", lambda: 1796707999.0):
                sensors._audit_poll(now=1796707999.0)  # la primera lectura fija el punto de partida
                with open(log, "a") as f:
                    f.write("\n".join(ROCKY_OPS[:2]) + "\n")
                sensors._audit_poll(now=1796707999.0)
        self.assertEqual(len([g for g in got if g.startswith("type=SOFTWARE_UPDATE")]), 2)


class RelativeNames(unittest.TestCase):
    """Revisión de W9: el directorio de un nombre relativo sale del INODO del registro PARENT."""

    def setUp(self):
        from unittest import mock
        from arx.modules import pkgtx
        self.t = pkgtx
        p = mock.patch.object(pkgtx, "_watched_inodes", lambda: {("fd:00", "77"): "/etc/sudoers.d"})
        p.start()
        self.addCleanup(p.stop)

    def facts(self, parent_name, name, cwd="/"):
        return {"at": 1.0, "cwd": cwd, "sc": {}, "paths": [
            {"nametype": "PARENT", "name": parent_name, "dev": "fd:00", "inode": "77"},
            {"nametype": "CREATE", "name": name, "dev": "fd:00", "inode": "90"}]}

    def test_a_relative_name_with_a_slash_is_not_doubled(self):
        self.assertEqual(self.t._files(self.facts("sudoers.d/", "sudoers.d/x", cwd="/etc")), ["/etc/sudoers.d/x"])

    def test_a_dirfd_relative_name_is_not_put_under_the_cwd(self):
        self.assertEqual(self.t._files(self.facts("/", "sudoers;6936e1a4")), ["/etc/sudoers.d/sudoers;6936e1a4"])


class _ManagerStillRunningBase(unittest.TestCase):
    def setUp(self):
        from unittest import mock
        from arx.modules import pkgdb, pkgtx
        self.t = pkgtx
        pkgtx.clear_cache()
        self.addCleanup(pkgtx.clear_cache)
        for obj, name, value in ((pkgdb, "backend", lambda: "rpm"), (pkgtx, "DNF_LOGS", ()),
                                 (pkgtx, "_load_ops", lambda: self.ops)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.ops = []

    def records(self, pid=5036, comm="dnf5", exe="/usr/bin/dnf5", at=1000.0):
        return [f'type=SYSCALL msg=audit({at}:7): arch=c00000b7 syscall=56 success=yes exit=3 ppid=1 pid={pid} '
                f'auid=1000 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=pts0 ses=3 comm="{comm}" '
                f'exe="{exe}" key="arx_ident"',
                f'type=CWD msg=audit({at}:7): cwd="/"',
                f'type=PATH msg=audit({at}:7): item=1 name="/etc/ssh/sshd_config" inode=5 dev=fd:00 mode=0100600 '
                f'nametype=CREATE']

    def checker(self):
        from unittest import mock
        c = mock.Mock()
        c.dpkg_ok.return_value = True
        c.tool.return_value = True
        c.owner.return_value = "openssh-server"
        return c


@_fakeproc.isolated
class ManagerStillRunning(_ManagerStillRunningBase):
    """Lo que escribe un gestor aún vivo espera a que cierre su transacción (el plugin escribe al cerrar)."""

    def test_alive_it_waits_up_to_half_an_hour(self):
        from unittest import mock
        with mock.patch.object(self.t, "_manager_alive", lambda pid, comm=None: str(pid) == "5036" and comm == "dnf5"):
            state, v = self.t.judge(self.records(), self.checker())
        self.assertEqual((state, v["max"]), ("pending", self.t.DEFER_ALIVE_MAX_S))

    def test_gone_without_its_operation_it_is_not_explained(self):
        from unittest import mock
        with mock.patch.object(self.t, "_manager_alive", lambda pid, comm=None: False):
            self.assertEqual(self.t.judge(self.records(), self.checker())[0], "unexplained")

    def test_closed_the_same_process_explains_it(self):
        self.ops = [{"at": 1100.0, "pid": 5036, "name": "openssh-server", "ver": "9.9p1-16", "op": "update"}]
        state, v = self.t.judge(self.records(), self.checker())
        self.assertEqual(state, "explained")
        self.assertEqual(v["package"], "openssh-server")

    def test_another_process_long_before_does_not(self):
        self.ops = [{"at": 2000.0, "pid": 5036, "name": "openssh-server", "ver": "9.9p1-16", "op": "update"}]
        from unittest import mock
        with mock.patch.object(self.t, "_manager_alive", lambda pid, comm=None: False):
            self.assertEqual(self.t.judge(self.records(pid=777), self.checker())[0], "unexplained")


class ManagerImpostor(_ManagerStillRunningBase):
    def test_a_live_impostor_named_dnf_is_not_the_package_manager(self):
        """Revisión de W9: `/root/dnf` (un script) escribe /etc/sudoers y se queda dormido: ni espera media hora ni
        cuenta como el gestor."""
        from unittest import mock

        from arx.modules import procring
        self.ops = [{"at": 1100.0, "pid": 5036, "name": "openssh-server", "ver": "9.9p1-16", "op": "update"}]
        rec = self.records(comm="dnf", exe="/usr/bin/python3.9")
        with mock.patch.object(procring, "_comm", lambda pid: "dnf"), \
                mock.patch.object(procring, "package_manager", lambda pid: False):
            self.assertEqual(self.t.judge(rec, self.checker())[0], "unexplained")
        with mock.patch.object(procring, "_comm", lambda pid: "dnf"), \
                mock.patch.object(procring, "package_manager", lambda pid: True):
            self.assertEqual(self.t.judge(rec, self.checker())[0], "explained")  # el dnf de verdad, ligado por pid


if __name__ == "__main__":
    unittest.main()
