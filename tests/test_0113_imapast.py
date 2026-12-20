"""0.1.3 · imposibles/08: imapast, lo que se ejecutó desde el arranque según IMA, y la cita del TPM que lo ancla."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import random  # noqa: E402
import struct  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx import p256  # noqa: E402
from arx.modules import imapast  # noqa: E402


# ── un registro sintético, con el formato del núcleo ────────────────────────────────────────────────────────────────
def _field(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def template_data(path: str, content: bytes = b"", algo: str = "sha256", digest: bytes | None = None) -> bytes:
    d = digest if digest is not None else hashlib.new(algo, content).digest()
    return _field(algo.encode() + b":\0" + d) + _field(path.encode() + b"\0")


def bin_entry(path: str, content: bytes = b"", name: str = "ima-ng", pcr: int = 10, violation: bool = False,
              extra: bytes = b"") -> bytes:
    data = template_data(path, content, digest=b"\0" * 32 if violation else None) + extra
    th = b"\0" * 20 if violation else hashlib.sha1(data).digest()
    return struct.pack("<I", pcr) + th + _field(name.encode()) + _field(data)


def ascii_line(path: str, content: bytes = b"") -> str:
    data = template_data(path, content)
    return f"10 {hashlib.sha1(data).hexdigest()} ima-ng sha256:{hashlib.sha256(content).hexdigest()} {path}"


BOOT = ("boot_aggregate", b"\x00" * 32)
LOG = [BOOT, ("/usr/lib/systemd/systemd", b"systemd"), ("/usr/bin/bash", b"bash"), ("/usr/sbin/sshd", b"sshd"),
       ("/usr/local/bin/tool", b"tool"), ("/dev/shm/x", b"shm")]


def make_log(items=LOG) -> bytes:
    return b"".join(bin_entry(p, c) for p, c in items)


class TheLog(unittest.TestCase):
    def test_binary_roundtrip(self):
        es = imapast.parse_binary(make_log())
        self.assertEqual([e.path for e in es], [p for p, _ in LOG])
        self.assertEqual(es[2].algo, "sha256")
        self.assertEqual(es[2].digest, hashlib.sha256(b"bash").digest())
        self.assertEqual(imapast.template_hashes_ok(es), len(LOG))

    def test_ima_sig_and_names_with_spaces(self):
        raw = bin_entry("/opt/my app/run", b"x", name="ima-sig", extra=_field(b""))
        (e,) = imapast.parse_binary(raw)
        self.assertEqual((e.template, e.path), ("ima-sig", "/opt/my app/run"))
        self.assertEqual(imapast.template_hashes_ok([e]), 1)

    def test_legacy_ima_template(self):
        raw = struct.pack("<I", 10) + b"\x11" * 20 + _field(b"ima") + b"\x22" * 20 + _field(b"/sbin/init")
        (e,) = imapast.parse_binary(raw + make_log(LOG[1:2]))[:1]
        self.assertEqual((e.template, e.algo, e.digest, e.path), ("ima", "sha1", b"\x22" * 20, "/sbin/init"))

    def test_a_broken_entry_stops_the_parse(self):
        raw = make_log()
        es = imapast.parse_binary(raw[:-7])
        self.assertEqual(len(es), len(LOG) - 1)

    def test_a_tampered_entry_is_seen(self):
        raw = bytearray(make_log())
        raw[-5] ^= 1   # un byte del nombre de la última
        es = imapast.parse_binary(bytes(raw))
        self.assertEqual(imapast.template_hashes_ok(es), -len(LOG))

    def test_violation(self):
        es = imapast.parse_binary(make_log(LOG[:2]) + bin_entry("/var/log/x", violation=True))
        self.assertTrue(es[-1].violation)
        self.assertNotIn("/var/log/x", imapast.index(es)["path"])

    def test_ascii(self):
        text = "\n".join(ascii_line(p, c) for p, c in LOG[1:]) + "\n10 zz broken\n"
        es = imapast.parse_ascii(text)
        self.assertEqual([e.path for e in es], [p for p, _ in LOG[1:]])
        sig = ascii_line("/usr/bin/a b", b"q").replace("ima-ng", "ima-sig") + " 030204abcd"
        self.assertEqual(imapast.parse_ascii(sig)[0].path, "/usr/bin/a b")

    def test_read_log_prefers_binary(self):
        with tempfile.TemporaryDirectory() as d:
            b, a = os.path.join(d, "bin"), os.path.join(d, "asc")
            open(b, "wb").write(make_log())
            open(a, "w").write(ascii_line("/x", b"x"))
            self.assertEqual(len(imapast.read_log(b, a)), len(LOG))
            os.unlink(b)
            self.assertEqual([e.path for e in imapast.read_log(b, a)], ["/x"])
            os.unlink(a)
            self.assertIsNone(imapast.read_log(b, a))


class ThePolicy(unittest.TestCase):
    def test_tcb_does_not_measure_tmpfs(self):
        self.assertTrue(imapast.exec_measured(imapast.TCB_RULES, imapast.FS_MAGIC["ext4"], 1000))
        self.assertFalse(imapast.exec_measured(imapast.TCB_RULES, imapast.FS_MAGIC["tmpfs"], 0))

    def test_the_proposed_policy_measures_tmpfs_and_not_pseudo(self):
        rules = imapast.parse_rules(imapast.proposed_policy())
        self.assertTrue(imapast.exec_measured(rules, imapast.FS_MAGIC["tmpfs"], 0))
        self.assertTrue(imapast.exec_measured(rules, imapast.FS_MAGIC["overlay"], 0))
        self.assertFalse(imapast.exec_measured(rules, imapast.FS_MAGIC["proc"], 0))
        self.assertTrue(any(r.get("func") == "MMAP_CHECK" for r in rules))

    def test_conditions(self):
        rules = imapast.parse_rules("measure func=BPRM_CHECK uid=0\n")
        self.assertTrue(imapast.exec_measured(rules, 0xEF53, 0))
        self.assertFalse(imapast.exec_measured(rules, 0xEF53, 1000))
        self.assertIsNone(imapast.exec_measured(imapast.parse_rules("measure func=BPRM_CHECK fsuuid=ab\n"), 1, 0))
        self.assertIsNone(imapast.exec_measured(imapast.parse_rules("dont_measure fsmagic=0x1\nmeasure\n"), None, 0))
        self.assertFalse(imapast.exec_measured(imapast.parse_rules("measure func=FILE_CHECK\n"), 0xEF53, 0))
        self.assertFalse(imapast.exec_measured(None, 0xEF53, 0))

    def test_where_the_rules_come_from(self):
        with tempfile.TemporaryDirectory() as d:
            pol, cmd, etc = (os.path.join(d, n) for n in ("pol", "cmd", "etc"))
            open(cmd, "w").write("ro quiet ima_policy=tcb\n")
            self.assertEqual(imapast.rules(pol, cmd, etc)[1], "cmdline:tcb")
            open(cmd, "w").write("ro\n")
            open(etc, "w").write(imapast.proposed_policy())
            boot_only = imapast.parse_binary(make_log(LOG[:1]))
            self.assertEqual(imapast.rules(pol, cmd, etc, boot_only), (None, "none"))
            got, src = imapast.rules(pol, cmd, etc, imapast.parse_binary(make_log()))
            self.assertEqual(src, "file")
            self.assertTrue(imapast.exec_measured(got, imapast.FS_MAGIC["tmpfs"], 0))
            open(pol, "w").write("measure func=BPRM_CHECK\n")
            self.assertEqual(imapast.rules(pol, cmd, etc)[1], "kernel")


class FakeProc:
    """Un /proc de mentira: status con uid y ppid, y exe como enlace al fichero que «corre»."""

    def __init__(self, root: str):
        self.root, self.files = root, os.path.join(root, "files")
        os.makedirs(self.files)

    def add(self, pid: int, ppid: int, uid: int, name: str, content: bytes, deleted: bool = False) -> str:
        d = os.path.join(self.root, str(pid))
        os.makedirs(d)
        with open(os.path.join(d, "status"), "w") as f:
            f.write(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nPPid:\t{ppid}\n")
        real = os.path.join(self.files, name.strip("/").replace("/", "_"))
        with open(real, "wb") as f:
            f.write(content)
        target = real + (" (deleted)" if deleted else "")
        if deleted:
            os.rename(real, target)
        os.symlink(target, os.path.join(d, "exe"))
        return real


class Explain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc = FakeProc(self.tmp.name)
        self.paths = {}
        # PID 1 systemd, 400 sshd, 500 bash (uid 1000), 600 root de un padre sin root
        for pid, ppid, uid, name, content in ((1, 0, 0, "/usr/lib/systemd/systemd", b"systemd"),
                                               (400, 1, 0, "/usr/sbin/sshd", b"sshd"),
                                               (500, 400, 1000, "/usr/bin/bash", b"bash"),
                                               (600, 500, 0, "/usr/local/bin/tool", b"tool"),
                                               (700, 500, 0, "/dev/shm/x", b"shm"),
                                               (800, 500, 0, "/usr/bin/other", b"never measured"),
                                               (900, 500, 0, "/usr/bin/patched", b"patched")):
            self.paths[pid] = self.proc.add(pid, ppid, uid, name, content)
        self.names = {v: k for k, v in self.paths.items()}
        self.pkg = {400: ("openssh-server", True), 500: ("bash", True), 1: ("systemd", True),
                    900: ("coreutils", False)}
        log = LOG + [("/usr/bin/patched", b"patched")]
        self.entries = imapast.parse_binary(make_log(log))
        self.idx = imapast.index(self.entries)
        self.magic = {self.paths[700]: imapast.FS_MAGIC["tmpfs"]}
        patcher = mock.patch.object(imapast, "_fstype_magic", side_effect=self._magic)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def _magic(self, fd):
        ino = os.fstat(fd).st_ino
        for real, m in self.magic.items():
            if os.stat(real).st_ino == ino:
                return m
        return imapast.FS_MAGIC["ext4"]

    def copy(self, path, digests):
        return self.pkg.get(self.names.get(path), (None, None))

    def ex(self, pid, rules=None, source="cmdline:tcb"):
        return imapast.explain(pid, self.idx, imapast.TCB_RULES if rules is None else rules, source,
                               self.tmp.name, self.copy)

    def test_packaged_chain_is_explained(self):
        got = self.ex(400)
        self.assertEqual(got["verdict"], "explained")
        self.assertEqual([f["pid"] for f in got["chain"]], [400, 1])

    def test_unpackaged_measured(self):
        got = self.ex(600)
        self.assertEqual(got["verdict"], "unpackaged")
        self.assertEqual([f["state"] for f in got["chain"]], ["unpackaged", "explained", "explained", "explained"])

    def test_unmeasured_where_the_policy_measures(self):
        got = self.ex(800)
        self.assertEqual(got["verdict"], "unmeasured")
        self.assertTrue(got["chain"][0]["policy_measures"])

    def test_tmpfs_under_tcb(self):
        self.entries = imapast.parse_binary(make_log(LOG[:5]))   # tcb no midió /dev/shm/x
        self.idx = imapast.index(self.entries)
        got = self.ex(700)
        self.assertEqual(got["verdict"], "unmeasured")
        self.assertFalse(got["chain"][0]["policy_measures"])

    def test_a_copy_of_measured_code_in_an_unmeasured_place(self):
        """tcb no mide tmpfs: una copia de algo medido (aquí, de /usr/local/bin/tool) que corre de /dev/shm no se da por
        medida: lo que corre ahí no lo midió nadie, aunque su contenido se conozca."""
        real = self.proc.add(720, 500, 0, "/dev/shm/copy", b"tool")
        self.magic[real] = imapast.FS_MAGIC["tmpfs"]
        got = self.ex(720)
        self.assertEqual(got["verdict"], "unmeasured")
        self.assertTrue(got["chain"][0]["known_content"])
        rules = imapast.parse_rules(imapast.proposed_policy())   # la propuesta sí lo mide: renombrado, cuenta
        self.assertTrue(self.ex(720, rules, "file")["chain"][0]["measured"])

    def test_package_path_with_other_content(self):
        self.assertEqual(self.ex(900)["verdict"], "not_package_copy")

    def test_pid1_before_a_policy_loaded_by_systemd(self):
        self.entries = imapast.parse_binary(make_log([LOG[0]] + LOG[2:]))   # systemd sin medir
        self.idx = imapast.index(self.entries)
        got = self.ex(400, imapast.parse_rules(imapast.proposed_policy()), "file")
        self.assertEqual(got["verdict"], "explained")
        self.assertEqual(got["chain"][-1]["state"], "before_policy")
        self.assertEqual(self.ex(400)["verdict"], "unmeasured")   # con ima_policy= en el arranque, sí cuenta

    def test_measured_by_digest_after_replacement(self):
        pid = 950
        self.proc.add(pid, 1, 0, "/usr/local/bin/gone", b"tool", deleted=True)
        got = self.ex(pid)
        self.assertTrue(got["chain"][0]["deleted"])
        self.assertTrue(got["chain"][0]["measured"])
        self.assertEqual(got["chain"][0]["measured_as"], ["/usr/local/bin/tool"])

    def test_judge(self):
        found = [{"pid": 600, "exe": "/usr/local/bin/tool", "sev": "med"}, {"pid": 400, "exe": "/usr/sbin/sshd"},
                 {"pid": 800, "exe": "/usr/bin/other", "sev": "med"}]
        out = imapast.judge(found, self.tmp.name, self.entries, (imapast.TCB_RULES, "cmdline:tcb"), self.copy)
        self.assertEqual([o["sev"] for o in out], ["high", "med", "high"])
        self.assertEqual(out[0]["ima"]["verdict"], "unpackaged")
        none = imapast.judge(found[:1], self.tmp.name, [], (None, "none"), self.copy)
        self.assertEqual((none[0]["sev"], none[0]["ima"]["verdict"]), ("med", "no_ima"))

    def test_gone(self):
        self.assertEqual(self.ex(12345)["verdict"], "gone")


class TheAnchor(unittest.TestCase):
    def setUp(self):
        self.entries = imapast.parse_binary(make_log() + bin_entry("/var/log/x", violation=True))

    def kernel_pcr(self, entries, bank="sha256"):
        """El PCR como lo extiende el núcleo, escrito aparte del código de replay."""
        n = imapast.DIGEST_LEN[bank]
        v = b"\0" * n
        for e in entries:
            ext = b"\xff" * n if e.violation else (e.template_hash if bank == "sha1" else hashlib.new(bank, e.data).digest())
            v = hashlib.new(bank, v + ext).digest()
        return v

    def test_replay_matches_the_kernel_rule(self):
        self.assertEqual(imapast.replay(self.entries), self.kernel_pcr(self.entries))
        self.assertEqual(imapast.replay(self.entries, "sha1"), self.kernel_pcr(self.entries, "sha1"))

    def test_anchor_by_prefix(self):
        pcr = self.kernel_pcr(self.entries[:4])
        got = imapast.anchor(self.entries, read_pcr=lambda bank: pcr)
        self.assertEqual((got["anchor"], got["matched"]), ("tpm", 4))

    def test_mismatch(self):
        pcr = self.kernel_pcr(self.entries)
        forged = self.entries[:2] + self.entries[3:]
        self.assertEqual(imapast.anchor(forged, read_pcr=lambda bank: pcr)["anchor"], "mismatch")
        swapped = list(self.entries)
        swapped[1], swapped[2] = swapped[2], swapped[1]
        self.assertEqual(imapast.anchor(swapped, read_pcr=lambda bank: pcr)["anchor"], "mismatch")

    def test_legacy_padding(self):
        n = 32
        v = b"\0" * n
        for e in self.entries:
            v = hashlib.sha256(v + (b"\xff" * n if e.violation else e.template_hash.ljust(n, b"\0"))).digest()
        got = imapast.anchor(self.entries, read_pcr=lambda bank: v)
        self.assertEqual((got["anchor"], got.get("legacy")), ("tpm", True))

    def test_no_tpm_and_no_data(self):
        self.assertEqual(imapast.anchor(self.entries, read_pcr=lambda bank: None)["anchor"], "no tpm")
        ascii_only = imapast.parse_ascii("\n".join(ascii_line(p, c) for p, c in LOG))
        self.assertEqual(imapast.anchor(ascii_only, read_pcr=lambda bank: b"\1" * 32)["anchor"], "no data")

    def test_pcr_now(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "pcr-sha256"))
            open(os.path.join(d, "pcr-sha256", "10"), "w").write("AB" * 32 + "\n")
            self.assertEqual(imapast.pcr_now("sha256", 10, d), b"\xab" * 32)
            self.assertIsNone(imapast.pcr_now("sha1", 10, d))


# ── la cita: un TPM de mentira que firma como uno de verdad ─────────────────────────────────────────────────────────
def _b2(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def ecc_key(rng):
    d = rng.randrange(1, p256.N)
    x, y, z = p256._mul2(d, 0, (p256.GX, p256.GY, 1))
    zi = pow(z, -1, p256.P)
    return d, (x * zi * zi % p256.P, y * zi * zi * zi % p256.P)


def ecc_sign(d, msg, rng):
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    while True:
        k = rng.randrange(1, p256.N)
        x, _y, z = p256._mul2(k, 0, (p256.GX, p256.GY, 1))
        zi = pow(z, -1, p256.P)
        r = (x * zi * zi % p256.P) % p256.N
        s = pow(k, -1, p256.N) * (e + r * d) % p256.N
        if r and s:
            return r, s


def ecc_public(pt) -> bytes:
    body = (struct.pack(">HHI", imapast.TPM_ALG_ECC, 0x000B, 0x00050072) + _b2(b"") +
            struct.pack(">HHHHH", imapast.TPM_ALG_NULL, imapast.TPM_ALG_ECDSA, 0x000B, imapast.TPM_ECC_NIST_P256,
                        imapast.TPM_ALG_NULL) +
            _b2(pt[0].to_bytes(32, "big")) + _b2(pt[1].to_bytes(32, "big")))
    return _b2(body)


def _prime(bits, rng):
    while True:
        c = rng.getrandbits(bits) | (1 << bits - 1) | 1
        if all(c % p for p in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31)) and all(
                pow(rng.randrange(2, c - 1), c - 1, c) == 1 for _ in range(12)):
            return c


def rsa_key(rng):
    while True:
        p, q = _prime(512, rng), _prime(512, rng)
        n, phi = p * q, (p - 1) * (q - 1)
        try:
            return n, 65537, pow(65537, -1, phi)
        except ValueError:
            continue


def rsa_sign(key, msg):
    n, _e, d = key
    k = (n.bit_length() + 7) // 8
    t = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(msg).digest()
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(k, "big")


def rsa_public(key) -> bytes:
    n, _e, _d = key
    body = (struct.pack(">HHI", imapast.TPM_ALG_RSA, 0x000B, 0x00050072) + _b2(b"") +
            struct.pack(">HHHHI", imapast.TPM_ALG_NULL, imapast.TPM_ALG_RSASSA, 0x000B, 1024, 0) +
            _b2(n.to_bytes(128, "big")))
    return _b2(body)


def name_of(public: bytes) -> bytes:
    return struct.pack(">H", 0x000B) + hashlib.sha256(public[2:]).digest()


def attest(signer: bytes, nonce: bytes, pcrs: list[bytes], reset: int = 3, sel=(10,)) -> bytes:
    bits = bytearray(3)
    for n in sel:
        bits[n // 8] |= 1 << (n % 8)
    digest = hashlib.sha256(b"".join(pcrs)).digest()
    return (struct.pack(">IH", imapast.TPM_GENERATED, imapast.TPM_ST_ATTEST_QUOTE) + _b2(signer) + _b2(nonce) +
            struct.pack(">QIIB", 123456, reset, 0, 1) + struct.pack(">Q", 0x2023) +
            struct.pack(">I", 1) + struct.pack(">HB", 0x000B, 3) + bytes(bits) + _b2(digest))


class TheQuote(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(8)
        self.entries = imapast.parse_binary(make_log())
        self.pcr = imapast.replay(self.entries)
        self.nonce = bytes(range(32))

    def ecc(self, pcrs=None, nonce=None, reset=3, signer=None):
        d, pt = ecc_key(self.rng)
        pub = ecc_public(pt)
        msg = attest(name_of(pub) if signer is None else signer, nonce or self.nonce, pcrs or [self.pcr], reset)
        r, s = ecc_sign(d, msg, self.rng)
        sig = struct.pack(">HH", imapast.TPM_ALG_ECDSA, 0x000B) + _b2(r.to_bytes(32, "big")) + _b2(s.to_bytes(32, "big"))
        return msg, sig, pub

    def verify(self, msg, sig, pub, entries=None, nonce=None, last_reset=None):
        pcr = imapast.replay(self.entries if entries is None else entries)
        return imapast.verify_quote(msg, sig, pub, nonce or self.nonce, {("sha256", 10): pcr}, last_reset)

    def test_good_ecdsa(self):
        got = self.verify(*self.ecc(), last_reset=3)
        self.assertEqual((got["ok"], got["reset_count"], got["rebooted"]), (True, 3, False))

    def test_good_rsassa(self):
        key = rsa_key(self.rng)
        pub = rsa_public(key)
        msg = attest(name_of(pub), self.nonce, [self.pcr])
        sig = struct.pack(">HH", imapast.TPM_ALG_RSASSA, 0x000B) + _b2(rsa_sign(key, msg))
        self.assertTrue(self.verify(msg, sig, pub)["ok"])
        bad = bytearray(sig)
        bad[-1] ^= 1
        self.assertEqual(self.verify(msg, bytes(bad), pub)["why"], "signature")

    def test_the_log_must_be_the_quoted_one(self):
        q = self.ecc()
        self.assertEqual(self.verify(*q, entries=self.entries[:-1])["why"], "pcr digest")
        self.assertEqual(self.verify(*q, entries=self.entries[:2] + self.entries[3:])["why"], "pcr digest")
        swapped = list(self.entries)
        swapped[2], swapped[3] = swapped[3], swapped[2]
        self.assertEqual(self.verify(*q, entries=swapped)["why"], "pcr digest")

    def test_qualified_signer(self):
        _d, ek_pt = ecc_key(self.rng)
        ek = ecc_public(ek_pt)
        d, pt = ecc_key(self.rng)
        pub = ecc_public(pt)
        qn_ek = struct.pack(">H", 0x000B) + hashlib.sha256(struct.pack(">I", 0x4000000B) + name_of(ek)).digest()
        qn = struct.pack(">H", 0x000B) + hashlib.sha256(qn_ek + name_of(pub)).digest()
        self.assertEqual(imapast.ak_signer(ek, pub), qn)
        msg = attest(qn, self.nonce, [self.pcr])
        r, s = ecc_sign(d, msg, self.rng)
        sig = struct.pack(">HH", imapast.TPM_ALG_ECDSA, 0x000B) + _b2(r.to_bytes(32, "big")) + _b2(s.to_bytes(32, "big"))
        pcrs = {("sha256", 10): self.pcr}
        self.assertTrue(imapast.verify_quote(msg, sig, pub, self.nonce, pcrs, signer=qn)["ok"])
        other = imapast.ak_signer(ecc_public(ecc_key(self.rng)[1]), pub)
        self.assertEqual(imapast.verify_quote(msg, sig, pub, self.nonce, pcrs, signer=other)["why"], "signer")

    def test_nonce_signer_signature(self):
        q = self.ecc()
        self.assertEqual(self.verify(*q, nonce=b"\1" * 32)["why"], "nonce")
        msg, sig, pub = q
        other = self.ecc()[2]
        self.assertEqual(self.verify(msg, sig, other)["why"], "signature")
        bad = bytearray(msg)
        bad[20] ^= 1
        self.assertEqual(self.verify(bytes(bad), sig, pub)["why"], "signature")

    def test_reboot_is_seen(self):
        got = self.verify(*self.ecc(reset=4), last_reset=3)
        self.assertTrue(got["rebooted"])

    def test_malformed(self):
        msg, sig, pub = self.ecc()
        self.assertIn("malformed", self.verify(msg[:-3], sig, pub)["why"])
        self.assertIn("malformed", self.verify(b"\0" * 4 + msg[4:], sig, pub)["why"])
        self.assertIn("malformed", self.verify(msg, b"\x00\x99\x00\x0b", pub)["why"])

    def test_missing_pcr(self):
        msg, sig, pub = self.ecc()
        self.assertIn("not supplied", imapast.verify_quote(msg, sig, pub, self.nonce, {})["why"])

    def test_parse_quote(self):
        msg = attest(b"\0\x0bname", b"n", [self.pcr], 9, sel=(0, 7, 10))
        q = imapast.parse_quote(msg)
        self.assertEqual((q["reset_count"], q["selection"], q["nonce"]), (9, [("sha256", [0, 7, 10])], b"n"))


if __name__ == "__main__":
    unittest.main()
