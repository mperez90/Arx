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

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import rpmdb  # noqa: E402

T = rpmdb.TAG


def header(tags: dict) -> bytes:
    """Una cabecera de rpm (sin la marca de 8 bytes, como en la base) con esas etiquetas: {tag: (tipo, valor)}."""
    index, data = [], b""
    for tag, (typ, value) in tags.items():
        if typ in (rpmdb.INT32, rpmdb.INT16):
            size = 4 if typ == rpmdb.INT32 else 2
            while len(data) % size:
                data += b"\0"
            off = len(data)
            vals = value if isinstance(value, list) else [value]
            data += struct.pack(f">{len(vals)}{'I' if size == 4 else 'H'}", *vals)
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


def package(name, version, files, *, epoch=None, config=(), keyid=None, scripts=None, arch="x86_64"):
    dirs = sorted({os.path.dirname(f) + "/" for f, _ in files})
    tags = {
        T["NAME"]: (rpmdb.STRING, name), T["VERSION"]: (rpmdb.STRING, version), T["RELEASE"]: (rpmdb.STRING, "1.el9"),
        T["ARCH"]: (rpmdb.STRING, arch), T["SOURCERPM"]: (rpmdb.STRING, f"{name}-{version}-1.el9.src.rpm"),
        T["BASENAMES"]: (rpmdb.STRING_ARRAY, [os.path.basename(f) for f, _ in files]),
        T["DIRNAMES"]: (rpmdb.STRING_ARRAY, dirs),
        T["DIRINDEXES"]: (rpmdb.INT32, [dirs.index(os.path.dirname(f) + "/") for f, _ in files]),
        T["FILEMODES"]: (rpmdb.INT16, [0o100755] * len(files)),
        T["FILESIZES"]: (rpmdb.INT32, [len(c) for _, c in files]),
        T["FILEFLAGS"]: (rpmdb.INT32, [rpmdb.FILE_CONFIG if f in config else 0 for f, _ in files]),
        T["FILEDIGESTS"]: (rpmdb.STRING_ARRAY, [hashlib.sha256(c).hexdigest() for _, c in files]),
        T["FILELINKTOS"]: (rpmdb.STRING_ARRAY, [""] * len(files)),
        T["FILEDIGESTALGO"]: (rpmdb.INT32, 8),
    }
    if epoch:
        tags[T["EPOCH"]] = (rpmdb.INT32, epoch)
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

    def test_without_an_architecture_nothing_is_downloaded(self):
        from unittest import mock
        with mock.patch.object(self.trust.shutil, "which", lambda name: "/usr/bin/dnf"), \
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
        self.assertEqual(got, {"package": "", "script": "/var/tmp/rpm-tmp.Ab12Cd"})


if __name__ == "__main__":
    unittest.main()
