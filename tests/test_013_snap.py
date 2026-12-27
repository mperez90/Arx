"""Un snap se conoce por lo que firma la tienda: su suma, su tamaño, su nombre y su revisión (snapseal).

Las aserciones de tests/data/snap son las públicas de mosquitto, canonical-livepatch y helm, como las guarda snapd. Lo demás se
firma aquí con claves que se hacen en la propia prueba, y los discos son una carpeta como la de sysfs."""
import base64
import functools
import hashlib
import os
import random
import re
import shutil
import struct
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import guard, knownunits as ku, snapseal as s, unithome  # noqa: E402

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "snap")
MOSQUITTO = "x-PgGy0u7NCtbPfifSifHGKS-ocidUFqvG7PaAYvP-ItQBva6WGt8t0jfQNPCEbu"
LIVEPATCH = "HzCXy26Ls0wCj483w-A5w54tHDYLNAIIKhfLMq4s4jjeag-QQEKavZwFXy6l4HJz"
UNIT = "/etc/systemd/system/snap.canonical-livepatch.canonical-livepatchd.service"
TEXT = """[Unit]
# Auto-generated, DO NOT EDIT
Description=Service for snap application canonical-livepatch.canonical-livepatchd
Requires=snap-canonical\\x2dlivepatch-427.mount
Wants=network.target
After=snap-canonical\\x2dlivepatch-427.mount network.target snapd.apparmor.service
X-Snappy=yes

[Service]
EnvironmentFile=-/etc/environment
ExecStart=/usr/bin/snap run canonical-livepatch.canonical-livepatchd
SyslogIdentifier=canonical-livepatch.canonical-livepatchd
Restart=on-failure
WorkingDirectory=/var/snap/canonical-livepatch/427
TimeoutStopSec=30s
Type=simple

[Install]
WantedBy=multi-user.target
"""


# ── claves y aserciones de prueba ─────────────────────────────────────────────────────────────────────────────────────
def prime(bits, rng):
    while True:
        n = rng.getrandbits(bits) | 3 << (bits - 2) | 1
        if n % 65537 != 1 and all(n % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43)) and \
                all(pow(a, n - 1, n) == 1 for a in (2, 3, 5)):
            return n


def mpi(n):
    return struct.pack(">H", n.bit_length()) + n.to_bytes((n.bit_length() + 7) // 8, "big")


def packet(tag, body):
    return base64.b64encode(b"\x01" + bytes([0xC0 | tag, 0xFF]) + struct.pack(">I", len(body)) + body)


class Key:
    def __init__(self, seed):
        rng = random.Random(seed)
        p, q = prime(1024, rng), prime(1024, rng)
        self.n, self.d = p * q, pow(65537, -1, (p - 1) * (q - 1))
        self.text = packet(6, b"\x04" + bytes(4) + b"\x01" + mpi(self.n) + mpi(65537))
        self.id = s._key_id(base64.b64decode(self.text))

    def sign(self, data):
        head = b"\x04\x00\x01\x0a" + struct.pack(">H", 6) + b"\x05\x02" + bytes(4)
        digest = hashlib.sha512(data + head + b"\x04\xff" + struct.pack(">I", len(head))).digest()
        info = bytes.fromhex("3051300d060960864801650304020305000440") + digest
        em = b"\x00\x01" + b"\xff" * (256 - len(info) - 3) + b"\x00" + info
        return packet(2, head + bytes(2) + digest[:2] + mpi(pow(int.from_bytes(em, "big"), self.d, self.n)))


@functools.cache
def key(seed):
    return Key(seed)


def write(path, raw):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(raw if isinstance(raw, bytes) else raw.encode())


def digest(raw):
    return base64.urlsafe_b64encode(hashlib.sha3_384(raw).digest()).decode().rstrip("=")


class Store:
    """Una tienda como la de verdad: una raíz, la clave que firma y lo que publica."""

    def __init__(self, at):
        self.at, self.root, self.key = at, key("root"), key("store")
        self.account_key()

    def put(self, path, signer, body=b"", **head):
        lines = [f"{k.replace('_', '-')}: {v}" for k, v in head.items()] + [f"sign-key-sha3-384: {signer.id}"]
        if body:
            lines.insert(1, f"body-length: {len(body)}")
        signed = "\n".join(lines).encode() + (b"\n\n" + body if body else b"")
        write(f"{self.at}/{path}", signed + b"\n\n" + signer.sign(signed) + b"\n")
        for f in (s._key, s._verified):
            f.cache_clear()
        s._INDEX.clear()

    def account_key(self, signer=None, **more):
        head = {"type": "account-key", "authority_id": "canonical", "public_key_sha3_384": self.key.id, "account_id": "canonical",
                "since": "2016-04-01T00:00:00.0Z", **more}
        self.put(f"account-key/{self.key.id}/active", signer or self.root, self.key.text, **head)

    def publish(self, name, rev, raw, snap_id="", file="active", publisher="canonical", **more):
        ident = snap_id or (name.replace("-", "") * 32)[:32]
        self.put(f"snap-declaration/16/{ident}/{file}", self.key, type="snap-declaration", authority_id="canonical",
                 series=16, snap_id=ident, snap_name=name, publisher_id=publisher, timestamp="2024-01-01T00:00:00Z")
        self.put(f"snap-revision/{digest(raw)}/active", self.key, **{
            "type": "snap-revision", "authority_id": "canonical", "snap_sha3_384": digest(raw), "snap_id": ident,
            "snap_revision": rev, "snap_size": len(raw), "timestamp": "2024-01-02T00:00:00.123456Z", **more})


    def account(self, ident, validation, user="acme", file="active", **more):
        self.put(f"account/{ident}/{file}", self.key, **{"type": "account", "authority_id": "canonical", "account_id": ident,
                                                         "username": user, "validation": validation, "timestamp": "2024-01-01T00:00:00Z", **more})


class Temp(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="arx-snap-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.set(SNAPS=f"{self.tmp}/snaps", ASSERTIONS=f"{self.tmp}/asserts", SITES=(f"{self.tmp}/snap",), SYS=f"{self.tmp}/sys")
        for f in (s._root.cache_clear, s._key.cache_clear, s._verified.cache_clear, s._INDEX.clear):
            f()
            self.addCleanup(f)

    def set(self, **kw):
        for name, value in kw.items():
            p = mock.patch.object(s, name, value)
            p.start()
            self.addCleanup(p.stop)

    def store(self):
        self.set(ROOT_ID=key("root").id, ROOT_KEY=key("root").text.decode())
        s._root.cache_clear()
        return Store(s.ASSERTIONS)


class Real(Temp):
    """Lo que firma la tienda de verdad."""

    def setUp(self):
        super().setUp()
        shutil.copytree(DATA, s.ASSERTIONS)

    def test_public_assertions(self):
        self.assertEqual(s.revision(MOSQUITTO), ("mosquitto", 1388, 2490368))
        self.assertEqual(s.revision(LIVEPATCH), ("canonical-livepatch", 427, 14082048))
        self.assertTrue(s.published("mosquitto", 1388, 2490368))
        for other in (("mosquitto", 1389, 2490368), ("mosquitto", 1388, 2490369), ("helm", 1388, 2490368), ("mosquitto", 427, 14082048)):
            self.assertFalse(s.published(*other), other)

    def test_who_publishes_it(self):
        for name, rev, user, sure in (("mosquitto", 1388, "mosquitto", True), ("canonical-livepatch", 427, "canonical", True),
                                      ("helm", 566, "snapcrafters", False)):
            got = s.seller(f"{s.SITES[0]}/{name}/{rev}/bin/x")
            self.assertEqual((got.name, got.user, got.sure), (name, user, sure))
        self.assertEqual(got.item, "snap:VY12auPDSljUlac4CZaOdMExw7IASsgB eEoV9TnaNkCzfJBu9SRhr2678vzyYV43")

    def test_an_account_that_is_not_as_signed_or_is_missing(self):
        at, site = f"{s.ASSERTIONS}/account/3iCZBXH3BDuc5Rt2tnfi9GRmPqYjfwJy/active", f"{s.SITES[0]}/mosquitto/1388/x"
        with open(at, "rb") as f:
            raw = f.read()
        write(at, raw.replace(b"username: mosquitto", b"username: mosquitta"))
        self.assertEqual(s.seller(site)[2:], ("3iCZBXH3BDuc5Rt2tnfi9GRmPqYjfwJy",) * 2 + (False,))
        shutil.copy(f"{DATA}/account/eEoV9TnaNkCzfJBu9SRhr2678vzyYV43/active", at)      # la de otro
        self.assertFalse(s.seller(site).sure)
        os.unlink(at)
        self.assertFalse(s.seller(site).sure)

    def test_each_part_is_signed(self):
        key_at = f"account-key/{os.listdir(DATA + '/account-key')[0]}/active"
        for path, was, now in ((f"snap-revision/{MOSQUITTO}/active", b"snap-revision: 1388", b"snap-revision: 1389"),
                               (f"snap-revision/{MOSQUITTO}/active", b"snap-size: 2490368", b"snap-size: 2490369"),
                               (f"snap-revision/{MOSQUITTO}/active", b"\n\nAcLBUgQAAQoABgUCavxswg", b"\n\nAcLBUgQAAQoABgUCavxswQ"),
                               ("snap-declaration/16/mDxT0cGOHKSs62MOHSK5Ype0Na5UU2LB/active.1", b"snap-name: mosquitto", b"snap-name: mosquitta"),
                               (key_at, b"since: 2016", b"since: 2015"), (key_at, b"AcbBTQRWhcGA", b"AcbBTQRWhcGB")):
            at = f"{s.ASSERTIONS}/{path}"
            with open(at, "rb") as f:
                raw = f.read()
            self.assertEqual(raw.count(was), 1, was)
            write(at, raw.replace(was, now))
            self.assertIsNone(s.revision(MOSQUITTO), now)
            write(at, raw)
            self.assertIsNotNone(s.revision(MOSQUITTO))

    def test_the_service_that_snapd_writes(self):
        write(f"{s.SNAPS}/canonical-livepatch_427.snap", b"")
        os.truncate(f"{s.SNAPS}/canonical-livepatch_427.snap", 14082048)
        with mock.patch.object(s.os.path, "realpath", lambda p, **_kw: p):
            self.assertTrue(s.unit(UNIT, TEXT))
            run = "ExecStart=/usr/bin/snap run canonical-livepatch.canonical-livepatchd\n"
            for was, now in ((run, run + "ExecStartPre=/opt/x\n"), ("snap run", "snap run --shell"), (run, run + run), (run, ""),
                             ("/usr/bin/snap", "/usr/local/bin/snap"), ("run canonical-livepatch.", "run mosquitto."),
                             ("canonical-livepatch/427", "canonical-livepatch/428"), ("-/etc/environment", "-/etc/x"),
                             ("Type=simple", "Type=simple\nRootDirectory=/opt"), ("Type=simple", "Type=simple\nEnvironment=LD_PRELOAD=/x")):
                self.assertFalse(s.unit(UNIT, TEXT.replace(was, now)), now)
            self.assertFalse(s.unit(UNIT.replace("canonical-livepatchd", "other"), TEXT))         # el servicio de otro
            self.assertFalse(s.unit(f"{UNIT}.d/x.conf", TEXT))                                    # un drop-in no lo escribe snapd
            os.truncate(f"{s.SNAPS}/canonical-livepatch_427.snap", 14082049)
            self.assertFalse(s.unit(UNIT, TEXT))
        with mock.patch.object(s.os.path, "realpath", lambda p, **_kw: "/opt/x.service"):
            self.assertFalse(s.unit(UNIT, TEXT))

    def test_a_drop_in_is_asked_apart(self):
        drop = f"{UNIT}.d/x.conf"
        with mock.patch.object(ku, "packages", lambda paths, fresh=False: {p: (False, "unpackaged") for p in paths}):
            got = ku.origin({UNIT: ku.Piece((UNIT,), lambda: ("", ""), UNIT, snap=lambda: True),
                             drop: ku.Piece((drop,), lambda: ("", ""), drop)}, {}, {})
            self.assertEqual((got[UNIT], got[drop][0]), ((True, ""), False))
            for said, want in ((None, None), (False, False)):         # aún se está sumando; no es de la tienda
                self.assertIs(ku.origin({UNIT: ku.Piece((UNIT,), lambda: ("", ""), UNIT, snap=lambda: said)}, {}, {})[UNIT][0], want)


class Signed(Temp):
    """Qué clave vale, y para qué."""
    RAW = b"hsqs" + bytes(5000)

    def setUp(self):
        super().setUp()
        self.shop = self.store()
        self.shop.publish("demo", 7, self.RAW)

    def said(self):
        return s.revision(digest(self.RAW))

    def test_the_store_key_in_its_time(self):
        self.assertEqual(self.said(), ("demo", 7, len(self.RAW)))
        for more, want in (({"until": "2030-01-01T00:00:00Z"}, True), ({"until": "2024-01-02T00:00:00Z"}, False),
                           ({"since": "2024-01-02T00:00:01Z"}, False), ({"account_id": "someone"}, False),
                           ({"authority_id": "someone"}, False), ({"constraints": ""}, False), ({"signer": self.shop.key}, False),
                           ({"signer": key("other")}, False)):
            self.shop.account_key(**more)
            self.assertEqual(self.said() is not None, want, more)

    def test_what_a_revision_says(self):
        for more in ({"authority_id": "someone"}, {"snap_sha3_384": digest(b"x")}, {"provenance": "someone"}, {"type": "snap-build"},
                     {"snap_id": "a" * 32}, {"snap_id": "../" * 10 + "aa"}, {"snap_revision": "x"}, {"timestamp": "yesterday"}):
            self.shop.publish("demo", 7, self.RAW, **more) if "snap_id" not in more else \
                self.shop.put(f"snap-revision/{digest(self.RAW)}/active", self.shop.key, type="snap-revision", authority_id="canonical",
                              snap_sha3_384=digest(self.RAW), snap_revision=7, snap_size=len(self.RAW), timestamp="2024-01-02T00:00:00Z", **more)
            self.assertIsNone(self.said(), more)

    def test_a_revision_that_snapd_is_still_writing(self):
        shop = self.store()
        shop.publish("demo", 7, b"seven")
        shop.publish("demo", 8, b"eight")
        late = f"{s.ASSERTIONS}/snap-revision/{digest(b'eight')}/active"
        os.rename(late, late + ".tmp")
        self.assertIsNone(s.published("demo", 8, None))
        self.assertIsNotNone(s.published("demo", 7, None))
        self.assertEqual(s._INDEX, [])
        os.rename(late + ".tmp", late)                                # la carpeta de fuera sigue como estaba
        self.assertIsNotNone(s.published("demo", 8, None))
        self.assertEqual(sorted(s._INDEX[0][1]), [7, 8])              # entera: ya se guarda

    def test_a_root_that_is_not_the_pinned_one(self):
        self.set(ROOT_ID=key("other").id)
        s._root.cache_clear(), s._key.cache_clear(), s._verified.cache_clear()
        self.assertIsNone(self.said())

    def test_a_long_or_strange_file(self):
        at = f"{s.ASSERTIONS}/snap-revision/{digest(self.RAW)}/active"
        for raw in (b"", b"\n\n", b"\xff\n\nx", b"type: snap-revision\ntype: snap-revision\n\nAA==", bytes(s.ASSERTION_MAX + 1)):
            write(at, raw)
            self.assertIsNone(self.said())


# ── los discos ────────────────────────────────────────────────────────────────────────────────────────────────────────
class Publisher(Temp):
    """De quién es: de Canonical, de alguien a quien la tienda ha verificado, o de quien se aceptó."""
    WHO = "Acme" * 8

    def setUp(self):
        super().setUp()
        self.shop = self.store()
        p = mock.patch.object(ku, "packages", lambda paths, fresh=False: {p: (False, "unpackaged") for p in paths})
        p.start()
        self.addCleanup(p.stop)

    def sell(self, rev=7, publisher=WHO, **kw):
        raw = f"demo {rev} {kw}".encode()
        write(f"{s.SNAPS}/demo_{rev}.snap", raw)
        self.shop.publish("demo", rev, raw, publisher=publisher, **kw)
        return f"{s.SITES[0]}/demo/{rev}/bin/tool"

    def known(self, site, *accepted, sums=("", "")):
        images = ku._pairs(accepted, " ")
        piece = ku.Piece((site,), lambda: sums, site, snap=lambda: s.seller(site) or False)
        return ku.origin({site: piece}, {site: "a" * 64}, {}, images=images)[site]

    def test_canonical_needs_no_account(self):
        self.assertEqual(self.known(self.sell(publisher="canonical")), (True, ""))

    def test_what_the_store_says_of_the_account(self):
        site = self.sell()
        self.assertEqual(self.known(site), (False, "publisher"))
        for said, want in (("unproven", False), ("starred", False), ("verified", True)):
            self.shop.account(self.WHO, said)
            self.assertIs(self.known(site)[0], want, said)
        self.shop.account(self.WHO, "unproven", file="active.1", revision=3)        # la más reciente
        self.assertFalse(self.known(site)[0])

    def test_accepted_once_for_the_next_revisions(self):
        item = s.seller(self.sell()).item
        self.assertEqual(self.known(self.sell(), item), (True, ""))
        self.assertEqual(self.known(self.sell(8), item), (True, ""))
        self.assertEqual(self.known(self.sell(8)), (False, "publisher"))            # se dejó de aceptar
        self.assertEqual(self.known(self.sell(8), sums=("a" * 64, "")), (True, ""))   # se aceptó ese fichero

    def test_another_publisher_or_another_snap(self):
        item = s.seller(self.sell()).item
        self.assertEqual(self.known(self.sell(8, publisher="Other123" * 4), item), (False, "publisher"))
        self.assertEqual(self.known(self.sell(9, snap_id="Demo" * 8), item), (False, "publisher"))

    def test_two_snaps_that_could_be_it(self):
        site = self.sell(snap_id="Twin" * 8)
        self.shop.publish("demo", 7, b"x" * os.path.getsize(f"{s.SNAPS}/demo_7.snap"), publisher="canonical")
        self.assertIsNone(s.seller(site))

    def test_when_the_file_is_gone(self):
        site = self.sell()
        os.unlink(f"{s.SNAPS}/demo_7.snap")
        self.assertEqual(s.seller(site).publisher, self.WHO)
        self.assertIsNone(s.seller(site.replace("/7/", "/8/")))

    def of_program(self, site, unit="snap.demo.daemon.service", code="publisher", **more):
        return ku.finding({"unit": unit, "unit_why": code, "unit_file": site, "unit_item": f"{site} sha256:{'b' * 64}", "unit_chain": True,
                           "exe": "/x", **more}, "kernel_surface", "demo", "bpf", {})

    def test_the_notice(self):
        self.shop.account(self.WHO, "starred", user="acme-tools")
        one, two = self.of_program(self.sell()), self.of_program(self.sell(8))
        self.assertEqual((one["set"], one["item"]), ("unit_images", s.seller(self.sell()).item))
        self.assertIn("demo es un snap que publica acme-tools, y la tienda no ha verificado quién es", one["detail"])
        self.assertIn("sudo systemctl restart snap.demo.daemon.service", one["why"])
        self.assertEqual(one["fp_key"], two["fp_key"])                              # la siguiente revisión es el mismo aviso

    def test_the_same_item_for_its_unit(self):
        site, unit = self.sell(), f"{self.tmp}/snap.demo.daemon.service"
        write(unit, "[Service]\nWorkingDirectory=/var/snap/demo/7\n")
        self.set(UNIT=re.compile(f"{self.tmp}/" + s.UNIT.pattern.split("/system/")[1]))
        got = ku.finding({"unit": "snap.demo.daemon.service", "unit_why": "publisher", "unit_file": unit, "exe": "/x"},
                         "kernel_surface", "demo", "bpf", {})
        self.assertEqual((got["set"], got["item"]), ("unit_images", s.seller(site).item))

    def test_a_person_accepts_it(self):
        f = self.of_program(self.sell(), would=True)
        self.assertTrue(f["target"]["would"])
        with mock.patch.object(guard.baseline, "accept", lambda *a: self.fail("adopted")):
            self.assertFalse(guard._adopt_unit(f))

    def test_a_folder_mounted_while_arx_was_stopped(self):
        got = self.of_program(f"{s.SITES[0]}/demo/7", code="mounted")
        self.assertEqual(got["set"], "unit_programs")
        self.assertIn(f"sudo systemctl restart {os.path.realpath(s.SITES[0])}/demo/7 ", got["why"])
        self.assertIn("se montó con Arx parado", got["detail"])
        self.assertIn("O acepta esta versión", got["why"])
        self.assertIn("Si el aviso vuelve, o es la base de otros snaps (core*, snapd), reinicia el servidor.  O acepta", got["why"])

    def test_the_file_of_a_snap_changed_while_its_service_ran(self):
        with mock.patch.object(s, "SITES", ("/snap", "/var/lib/snapd/snap")):
            for site in ("/snap/demo/7", "/var/lib/snapd/snap/demo_two/7"):
                got = self.of_program(f"{site}/usr/bin/tool", code="edited", unit_item="")
                self.assertIn(f"sudo systemctl restart {os.path.realpath(site)} ", got["why"])
                self.assertNotIn("O acepta", got["why"])
            for other in ("/opt/snap/demo/7/tool", "/snap/demo/current/tool", "/snap/bin/tool"):
                self.assertIn("sudo systemctl restart snap.demo.daemon.service", self.of_program(other, code="edited", unit_item="")["why"])

    def test_code_from_the_command_line_in_a_snap(self):
        for unit, there in (("snap.demo.daemon.service", False), ("demo.service", True)):
            got = ku.finding({"unit": unit, "unit_why": "inline", "unit_chain": True, "exe": "/x"}, "kernel_surface", "demo", "bpf", {})
            self.assertIs("ExecStart" in got["why"], there)
            self.assertIs("unlock --minutes 10" in got["why"], not there)

    def test_what_the_guardian_says_reaches_every_unit(self):
        units = ku.Units(types.SimpleNamespace(ready=False, known_as=lambda cg: None, chain=False))
        u = units.units["x.service"] = ku.Unit("x.service")
        units.next_round, units.judge, seen = 1e18, lambda us: seen.append(units.images), []
        def told(images):
            u.ok, u.due = True, None
            units.told({}, {}, images)
            units.turn(0.0)
        told({"snap:x": ["y"], "docker.io/x": ["z"]}), told({"snap:x": ["y"]}), told({})
        self.assertEqual(seen, [{"snap:x": {"y"}}, {}])                             # al aceptarlo y al dejar de aceptarlo


class Homes:
    """El mapa de programas de unithome.Homes, en un diccionario."""
    chain = True

    def __init__(self):
        self.map = {}

    def progs(self):
        return dict(self.map)

    def prog(self, k):
        raw = self.map.get(k)
        return (struct.unpack_from("<I", raw)[0], struct.unpack_from("<Q", raw, 16)[0]) if raw else None

    def hold(self, k, ver, flags, path, seq=0, new=False):
        if not new and k not in self.map:
            return False
        self.map[k] = unithome._prog(flags, (seq, 0), ver, path)
        return True

    def distrust(self, k):
        self.map.pop(k, None)


class Shown(Temp):
    """Un .snap, su disco loop y dónde se monta. El programa que se ejecuta de él es un fichero de esa carpeta."""
    RAW = b"hsqs" + bytes(range(256)) * 40

    def setUp(self):
        super().setUp()
        self.shop, self.homes, self.seq, self.back, self.mounted = self.store(), Homes(), 0, {}, set()
        self.dev = os.stat(self.tmp).st_dev
        self.set(LOOP_MAJOR=os.major(self.dev))
        os.makedirs(s.SNAPS)
        os.makedirs(f"{s.SYS}/block"), os.makedirs(f"{s.SYS}/dev/block")
        from arx import sdbus
        from arx.modules import bpflsm, unitprogs
        for where, name, what in ((bpflsm, "file_generation_or_none", lambda fd: 1), (unitprogs, "_written", lambda fd: False),
                                  (s.Snaps, "_behind", staticmethod(lambda name, dev: self.back[name])),
                                  (s.os.path, "ismount", lambda p: p in self.mounted), (sdbus, "show", lambda *a, **kw: None)):
            p = mock.patch.object(where, name, what)
            p.start()
            self.addCleanup(p.stop)
        self.disk("sda")
        self.snaps = s.Snaps(self.homes)

    def disk(self, name):
        self.seq += 1
        write(f"{s.SYS}/block/{name}/diskseq", str(self.seq))
        write(f"{s.SYS}/block/{name}/ro", "0")

    def snap(self, name="demo", rev=7, raw=None, signed=True):
        raw = self.RAW + f"{name} {rev}".encode() if raw is None else raw
        if signed:
            self.shop.publish(name.partition("_")[0], rev, raw)
        write(f"{s.SNAPS}/{name}_{rev}.snap", raw)
        return f"{s.SNAPS}/{name}_{rev}.snap"

    def loop(self, path, n=0, back=None):
        """Lo que hace mount: un disco (el suyo, si ya lo había), su fichero y su carpeta en /snap, con un programa."""
        name = f"loop{n}"
        at = f"{s.SYS}/block/{name}"
        if not os.path.isdir(at):
            self.disk(name)
        elif os.path.isdir(f"{at}/loop"):
            self.free(n)
        self.seq += 1
        write(f"{at}/diskseq", str(self.seq))
        write(f"{at}/ro", "1\n"), write(f"{at}/dev", f"{s.LOOP_MAJOR}:{os.minor(self.dev)}\n")
        os.makedirs(f"{self.tmp}/keep", exist_ok=True)
        os.makedirs(f"{at}/loop")
        write(f"{at}/loop/backing_file", path + "\n")
        write(f"{at}/loop/offset", "0\n"), write(f"{at}/loop/sizelimit", "0\n")
        st = os.stat(back or path)
        self.back[name] = (st.st_dev, st.st_ino)
        link = f"{s.SYS}/dev/block/{s.LOOP_MAJOR}:{os.minor(self.dev)}"
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(f"../../block/{name}", link)
        snap, _name, rev = s._FILE.fullmatch(os.path.basename(path)).groups()
        base = f"{s.SITES[0]}/{snap}/{rev}"
        self.mounted.add(base)
        write(f"{base}/bin/tool", b"\x7fELF " + snap.encode())
        return f"{base}/bin/tool"

    def free(self, n):
        at = f"{s.SYS}/block/loop{n}"
        os.rename(f"{at}/loop", f"{self.tmp}/keep/{self.seq}")        # sin borrarla: otra tendría su mismo inodo
        self.seq += 1
        write(f"{at}/diskseq", str(self.seq))

    def ran(self, tool, real=None, at=None, snaps=None, pid=None):
        fd = os.open(tool, os.O_RDONLY)
        try:
            for _ in range(20):
                got = (snaps or self.snaps).program(fd, real or tool, time.monotonic_ns() if at is None else at, pid)
                if got is not None:
                    return got
        finally:
            os.close(fd)

    def up(self, **kw):
        """Un snap montado antes de que empezara Arx."""
        tool = self.loop(self.snap(**kw))
        self.snaps.observe()
        return tool


class Disks(Shown):
    def test_a_signed_snap(self):
        tool = self.up()
        self.assertEqual(self.ran(tool), tool)
        self.assertEqual(self.ran(tool, real="/bin/tool"), tool)      # un snap ve su base en la raíz
        self.assertIs(self.ran(tool, real="/bin/other"), False)

    def test_summed_once_and_in_slices(self):
        tool = self.up()
        fd = os.open(tool, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        reads = []
        with mock.patch.multiple(s, SLICE_S=0, CHUNK=4096), \
                mock.patch.object(s.os, "pread", lambda *a, real=os.pread: reads.append(a) or real(*a), create=True):
            said = [self.snaps.program(fd, tool, time.monotonic_ns(), None) for _ in range(6)]
        self.assertEqual(said, [None] * 3 + [tool] * 3)
        self.assertEqual(len(reads), 4)

    def test_what_the_store_did_not_sign(self):
        for n, kw in enumerate(({"signed": False}, {"name": "other", "raw": self.RAW + b"demo 9"}, {"rev": 8, "raw": self.RAW + b"demo 9"})):
            if n == 0:
                self.shop.publish("demo", 9, self.RAW + b"demo 9")
            with self.subTest(kw):
                kw = {"signed": False, **kw}
                snaps, tool = s.Snaps(Homes()), self.loop(self.snap(**kw))
                snaps.observe()
                self.assertIs(self.ran(tool, snaps=snaps), False)

    def test_one_byte_of_the_file(self):
        path = self.snap()
        with open(path, "r+b") as f:
            f.seek(100), f.write(b"\xff")
        tool = self.loop(path)
        self.snaps.observe()
        self.assertIs(self.ran(tool), False)

    def test_a_local_file_has_no_revision(self):
        path = f"{s.SNAPS}/demo_x1.snap"
        write(path, self.RAW)
        self.snaps.observe()
        self.assertEqual(self.snaps.held, {})

    def test_a_folder_instead_of_a_disk(self):
        tool = self.up()
        with mock.patch.object(s, "LOOP_MAJOR", s.LOOP_MAJOR + 1):
            self.assertIs(self.ran(tool), False)

    def test_a_loop_of_another_file(self):
        path = self.snap()
        write(f"{self.tmp}/else", b"else")
        tool = self.loop(path, back=f"{self.tmp}/else")
        self.snaps.observe()
        self.assertIs(self.ran(tool), False)

    def test_a_loop_of_a_part(self):
        tool = self.up()
        for what in ("offset", "sizelimit"):
            write(f"{s.SYS}/block/loop0/loop/{what}", "4096\n")
            self.assertIs(self.ran(tool), False)
            write(f"{s.SYS}/block/loop0/loop/{what}", "0\n")
        write(f"{s.SYS}/block/loop0/ro", "0\n")
        self.assertIs(self.ran(tool), False)
        write(f"{s.SYS}/block/loop0/ro", "1\n")
        self.assertEqual(self.ran(tool), tool)

    def test_another_mount_on_top(self):
        tool = self.up()
        fd = os.open(tool, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        os.rename(tool, tool + ".old")
        write(tool, b"\x7fELF on top")                                 # en ese nombre hay ya otra cosa
        self.assertIs(self.snaps.program(fd, tool, time.monotonic_ns(), None), False)
        self.assertEqual(self.ran(tool), tool)
        self.mounted.clear()
        self.assertIs(self.ran(tool), False)

    def test_written_after_it_was_noted(self):
        tool = self.up()
        self.assertEqual(self.ran(tool), tool)
        held = self.snaps.held[f"{s.SNAPS}/demo_7.snap"]
        self.assertEqual((self.snaps.disks(held.key), self.snaps.fallen()), ([os.minor(self.dev)], set()))
        self.homes.distrust(held.key)                                 # lo que hace el núcleo cuando alguien lo abre para escribir
        self.assertEqual(self.snaps.fallen(), {held.key})
        self.assertIs(self.ran(tool), False)
        self.snaps.observe()                                          # se apunta otra vez, pero ese disco es de antes
        self.assertIs(self.ran(tool), False)
        self.snaps.forget(held.key)
        self.assertEqual((self.snaps.disks(held.key), self.snaps.fallen()), ([], set()))
        self.snaps.observe()
        tool = self.loop(f"{s.SNAPS}/demo_7.snap")
        self.snaps.observe()
        self.assertEqual(self.ran(tool), tool)                        # uno hecho después sí

    def test_the_same_revision_installed_again(self):
        tool = self.up()
        self.assertEqual(self.ran(tool), tool)
        path = f"{s.SNAPS}/demo_7.snap"
        old = self.snaps.held[path]
        os.rename(path, f"{self.tmp}/old")                            # con su inodo aún en uso
        self.snaps.observe()
        self.assertEqual((self.snaps.fallen(), self.snaps.disks(old.key)), ({old.key}, [os.minor(self.dev)]))
        self.snap()
        self.snaps.observe()
        self.assertEqual(self.snaps.disks(old.key), [os.minor(self.dev)])      # el disco sigue enseñando el de antes
        tool = self.loop(path)
        self.snaps.observe()
        self.assertEqual((self.ran(tool), self.snaps.disks(old.key)), (tool, []))
        self.assertEqual(self.snaps.disks(self.snaps.held[path].key), [os.minor(self.dev)])

    def test_what_changed_with_no_gate(self):
        self.up()
        path = f"{s.SNAPS}/demo_7.snap"
        self.assertEqual(self.snaps.since(0), [])                     # el que aún no se había sumado se suma
        self.assertIn(self.snaps.held[path].key, self.snaps.proved)
        self.assertEqual(self.snaps.since(0), [])
        self.homes.distrust(self.snaps.held[path].key)
        self.assertEqual(self.snaps.since(0), [os.minor(self.dev)])
        self.assertEqual(self.snaps.since(time.time_ns() + 10 ** 12), [])

    def test_changed_with_no_gate_and_not_from_the_store(self):
        self.up(signed=False)
        self.assertEqual(self.snaps.since(0), [os.minor(self.dev)])

    def test_changed_with_no_gate_and_no_time_to_sum(self):
        self.up()
        with mock.patch.object(s, "SINCE_S", 0), mock.patch.object(s, "SLICE_S", 0), mock.patch.object(s, "CHUNK", 64):
            self.assertEqual(self.snaps.since(0), [os.minor(self.dev)])

    def test_open_for_writing_when_noted(self):
        from arx.modules import unitprogs
        with mock.patch.object(unitprogs, "_written", lambda fd: True):
            tool = self.up()
            self.assertIs(self.ran(tool), False)

    def test_a_refresh_with_the_service_running_and_snapd_stopped(self):
        from arx import sdbus
        old = self.up()
        self.assertEqual(self.ran(old), old)
        path = self.snap(rev=8)
        self.snaps.observe()
        new = self.loop(path, 1)
        self.snaps.observe()
        with mock.patch.object(sdbus, "show", side_effect=AssertionError):
            self.assertEqual(self.ran(new), new)
        os.unlink(f"{s.SNAPS}/demo_7.snap")
        self.free(0)
        self.snaps.observe()
        self.assertEqual((self.ran(new), list(self.snaps.held)), (new, [path]))

    def test_the_first_snap_after_arx(self):
        self.snaps.observe()
        path = self.snap()
        self.snaps.observe()
        tool = self.loop(path)
        self.snaps.observe()
        self.assertEqual(self.ran(tool), tool)

    def test_a_disk_that_showed_something_unseen(self):
        self.snaps.observe()
        path = self.snap()
        self.snaps.observe()
        self.loop(path)
        tool = self.loop(path)                                        # dos veces entre una mirada y la siguiente
        self.snaps.observe()
        self.assertIs(self.ran(tool), False)

    def test_run_before_its_disk_was_there(self):
        self.snaps.observe()
        early = time.monotonic_ns()
        path = self.snap()
        self.snaps.observe()
        tool = self.loop(path)
        self.snaps.observe()
        self.assertIs(self.ran(tool, at=early - 10 ** 9), False)
        self.assertEqual(self.ran(tool), tool)

    def test_run_while_its_disk_was_being_seen(self):
        from arx import sdbus
        from arx.modules import fusefence
        tool = self.up()
        one = self.snaps.loops["loop0"]
        one.before, one.since = 1000, 10 ** 6                         # no estaba en 1000 y sí en 10**6; se ejecutó entre medias
        st = os.stat(tool)
        for exe, mount, want in ((st, None, tool), (os.stat(self.tmp), None, False), (OSError, "600", False), (OSError, "400", tool)):
            with mock.patch.object(fusefence, "proc_stat", side_effect=[exe] * 20), \
                    mock.patch.object(sdbus, "show", lambda *a, **kw: {"ActiveEnterTimestampMonotonic": mount} if mount else None):
                self.assertEqual(self.ran(tool, at=500_000, pid=5), want)

    def test_a_second_gate(self):
        tool = self.up()
        self.assertEqual(self.ran(tool), tool)
        again = s.Snaps(self.homes)
        again.observe()
        self.assertEqual(self.ran(tool, snaps=again), tool)
        self.loop(f"{s.SNAPS}/demo_7.snap")                           # cambió sin ninguno en marcha
        third = s.Snaps(self.homes)
        third.observe()
        self.assertIs(self.ran(tool, snaps=third), False)

    def test_a_classic_snap(self):
        tool = self.up(name="helm", rev=566)
        self.assertEqual(self.ran(tool), tool)                        # se ejecuta con la raíz de la máquina: su nombre es el de /snap

    def test_an_instance_of_a_snap(self):
        tool = self.up(name="demo_two")
        self.assertEqual(self.ran(tool), tool)

    def test_the_folder_a_disk_showed(self):
        self.up()
        minor = os.minor(self.dev)
        self.assertEqual(self.snaps.mounted(minor), f"{s.SITES[0]}/demo/7")
        with mock.patch.object(s.Snaps, "_attr", staticmethod(lambda n, what: f"{s.SNAPS}/demo_7.snap (deleted)")):
            self.assertEqual(self.snaps.mounted(minor), f"{s.SITES[0]}/demo/7")
        for other in (f"{s.SNAPS}/demo_8.snap", f"{self.tmp}/demo_7.snap", "/x"):    # lo que la tienda no publicó
            with mock.patch.object(s.Snaps, "_attr", staticmethod(lambda n, what, o=other: o)):
                self.assertEqual(self.snaps.mounted(minor), "")

    def test_without_the_map_nothing_is_noted(self):
        self.homes.chain = False
        tool = self.up()
        self.assertEqual((self.homes.map, self.ran(tool)), ({}, False))

    def test_names_inside_a_snap(self):
        self.up()
        self.assertEqual(self.snaps.places(os.minor(self.dev), "/bin/tool"), [f"{s.SITES[0]}/demo/7/bin/tool"])
        self.assertEqual(self.snaps.places(os.minor(self.dev) + 1, "/bin/tool"), [])


class ItsPrograms(Shown):
    """Lo que se dice de un programa que está en un disco loop, según lo que se sepa de su .snap."""
    WHO = "Acme" * 8

    def setUp(self):
        super().setUp()
        from arx.modules import unitprogs
        self.homes.__dict__.update(seen=lambda k: None, watch=lambda *a: None, trust=lambda *a: True)
        for where, name, what in ((unitprogs.b, "kernel_dev_of", lambda fd, dev=None: s.LOOP_MAJOR << 20 | os.minor(self.dev)),
                                  (ku, "packages", lambda paths, fresh=False: {p: (False, "unpackaged") for p in paths})):
            p = mock.patch.object(where, name, what)
            p.start()
            self.addCleanup(p.stop)
        self.p = unitprogs.Programs(self.homes, None, lambda *a, **k: None)
        self.p.snaps, self.p.heard = self.snaps, True

    def used(self, tool):
        st = os.stat(tool)
        fid = {"ino": st.st_ino, "dev": s.LOOP_MAJOR << 20 | os.minor(self.dev), "gen": 1, "ct": divmod(st.st_ctime_ns, 10 ** 9)}
        for _ in range(20):
            if (got := self.p._check("", tool, fid, b"k" * 16, None, time.monotonic_ns())) is not None:
                return got

    def of(self, publisher):
        raw = self.RAW + publisher.encode()
        self.shop.publish("demo", 7, raw, publisher=publisher)
        write(f"{s.SNAPS}/demo_7.snap", raw)
        tool = self.loop(f"{s.SNAPS}/demo_7.snap")
        self.snaps.observe()
        return tool

    def test_of_canonical(self):
        self.assertTrue(self.used(self.of("canonical")).ok)

    def test_of_another_until_it_is_accepted(self):
        tool = self.of(self.WHO)
        got = self.used(tool)
        self.assertEqual((got.ok, got.code, got.path), (False, "publisher", tool))
        self.p.images = ku._pairs([s.seller(tool).item], " ")
        self.assertTrue(self.used(tool).ok)
        self.p.images = {}
        self.assertEqual(self.used(tool).code, "publisher")

    def test_its_disk_cannot_be_told(self):
        tool = self.of("canonical")
        self.snaps.loops.clear(), self.snaps.held.clear()
        with mock.patch.object(s.Snaps, "program", lambda *a: False):
            got = self.used(tool)
            self.assertEqual((got.ok, got.code, got.path), (False, "mounted", f"{s.SITES[0]}/demo/7"))
            self.assertIn(" sha256:", got.item)                                    # se puede aceptar ese fichero
            with mock.patch.object(s.Snaps, "mounted", lambda *a: ""):
                self.assertEqual(self.used(tool).code, "unpackaged")


class Standing(unittest.TestCase):
    def test_not_said_while_it_is_looked_at(self):
        units = ku.Units(types.SimpleNamespace(ready=False, known_as=lambda cg: self.known, chain=False))
        u = units.units["x.service"] = ku.Unit("x.service")
        units.names[5], self.known = "x.service", None
        u.ok, u.mark, u.dirty = True, None, False
        self.assertIsNone(units.standing(5, 10))                      # su cgroup se acaba de hacer
        u.ok = False
        self.assertIs(units.standing(5, 10), False)
        u.dirty = True
        self.assertIsNone(units.standing(5, 10))                      # sus ficheros acaban de cambiar


if __name__ == "__main__":
    unittest.main()
