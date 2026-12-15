"""0.1.2 · canarios (idea A): tokens, contenido de los cebos, nombres y sobres del eco, con los vectores compartidos con
el Worker (tests/vectors/canary.json). Regenerar los vectores: ARX_REGEN_VECTORS=1 python3 -m unittest
tests.test_0112_canarios_core"""
import base64
import configparser
import hashlib
import json
import os
import unittest
from pathlib import Path

os.environ["ARX_LANG"] = "es"

from arx import consensus, sealbox  # noqa: E402
from arx.modules import canaryecho as ce  # noqa: E402

VECTORS = Path(__file__).parent / "vectors" / "canary.json"
KEY = hashlib.sha256(b"arx-canary-test-key (solo pruebas)").digest()
ZONE = "example-echo.net"


def build_vectors() -> dict:
    tokens = []
    for epoch, slot in ((0, 0), (0, 1), (1, 0), (7, 123456)):
        t = ce.token_for(KEY, epoch, slot)
        tokens.append({"epoch": epoch, "slot": slot, "token": t, "tid": ce.tid_for(t),
                       "box_secret": ce.box_secret(KEY, t).hex(), "box": ce.box_public(KEY, t)})
    t0 = tokens[0]["token"]
    labels = [{"host": h, "zone": ZONE, "token": ce.parse_label(h, ZONE)} for h in (
        f"{t0}.{ZONE}", f"db-{t0}.{ZONE}", f"npm-{t0}.{ZONE}", f"git-{t0}.{ZONE}", f"{t0.upper()}.{ZONE}",
        f"{t0}.{ZONE}.", f"x-{t0}.{ZONE}", f"toolongpfx-{t0}.{ZONE}", f"{t0[:-1]}.{ZONE}", f"{t0}g.{ZONE}",
        f"a.{t0}.{ZONE}", f"{t0}.other.net", f"{t0}.sub.{ZONE}", f"-{t0}.{ZONE}", f"db_{t0}.{ZONE}", ZONE)]
    seals = []
    for i, tv in enumerate(tokens[:2]):
        hid = hashlib.sha256(f"hid-{i}".encode()).hexdigest()[:32]
        plain = consensus.canonical({"ctx": "arx-canary-echo-v1", "v": 1, "net": "lab", "tid": tv["tid"], "hid": hid,
                                     "at": 1765000000 + i, "via": "http", "asn": 64500 + i, "asorg": "Example AS",
                                     "country": "DE", "ip": f"203.0.113.{i + 7}", "client": "aws",
                                     "ua": "aws-cli/2.15.0", "method": "GET"})
        eph = hashlib.sha256(f"eph-{i}".encode()).digest()
        aad = ce.echo_aad("lab", tv["tid"], hid)
        blob = sealbox.seal_to(bytes.fromhex(tv["box"]), plain, aad, _eph=eph)
        seals.append({"box": tv["box"], "eph_secret": eph.hex(), "net": "lab", "tid": tv["tid"], "hid": hid,
                      "aad": aad.decode(), "plain": plain.decode(), "sealed": base64.b64encode(blob).decode()})
    uas = [{"ua": ua, "scanner": bool(ce.SCANNER_RE.search(ua))} for ua in (
        "TruffleHog", "trufflehog/3.88.0", "gitleaks", "ggshield/1.30", "GitGuardian-Validity", "aws-cli/2.15.0",
        "kubectl/v1.31.0 (linux/amd64) kubernetes/abc", "npm/10.8.2 node/v22.4.0", "git/2.43.0", "curl/8.5.0",
        "Mozilla/5.0", "")]
    return {"note": "Vectores de los canarios con eco (0.1.2). token = HMAC-SHA256(key, 'arx-canary-token-v1|<epoch>|"
                    "<slot>')[:16] hex; tid = SHA-256('arx-canary-id-v1|' + token); box = X25519(HMAC-SHA256(key, "
                    "'arx-canary-box-v1|' + token)); sealed = sealbox.seal_to(box, plain, aad) con la efímera fija",
            "key": KEY.hex(), "tokens": tokens, "labels": labels, "seals": seals, "user_agents": uas}


class Vectors(unittest.TestCase):
    def test_vectors_file_matches_python(self):
        built = build_vectors()
        if os.environ.get("ARX_REGEN_VECTORS") == "1":
            VECTORS.write_text(json.dumps(built, indent=1, sort_keys=True) + "\n")
        self.assertEqual(json.loads(VECTORS.read_text()), built)

    def test_python_opens_every_vector_seal(self):
        v = json.loads(VECTORS.read_text())
        for s, tv in zip(v["seals"], v["tokens"]):
            got = ce.open_echo(s["sealed"], KEY, tv["token"], s["net"], s["tid"], s["hid"])
            self.assertEqual(consensus.canonical(got).decode(), s["plain"])


class Tokens(unittest.TestCase):
    def test_deterministic_and_distinct(self):
        a = ce.token_for(KEY, 0, 0)
        self.assertEqual(a, ce.token_for(KEY, 0, 0))
        self.assertRegex(a, r"^[0-9a-f]{32}$")
        seen = {ce.token_for(KEY, e, s) for e in range(3) for s in range(50)}
        self.assertEqual(len(seen), 150)
        self.assertNotEqual(a, ce.token_for(os.urandom(32), 0, 0))   # otra llave, otro token

    def test_tid_and_box_do_not_reveal_the_token(self):
        t = ce.token_for(KEY, 0, 0)
        tid, box = ce.tid_for(t), ce.box_public(KEY, t)
        self.assertNotIn(t, tid + box)
        # una caja por canario: dos canarios del mismo host no comparten nada que D1 vea
        t2 = ce.token_for(KEY, 0, 1)
        self.assertNotEqual(ce.box_public(KEY, t2), box)

    def test_bad_epoch_or_slot(self):
        for e, s in ((-1, 0), (0, -1), (True, 0), ("1", 0)):
            with self.assertRaises(ValueError):
                ce.token_for(KEY, e, s)


class Content(unittest.TestCase):
    def test_every_kind_carries_its_host_and_no_mark(self):
        t = ce.token_for(KEY, 2, 3)
        for kind in ce.KINDS:
            text = ce.content(kind, KEY, t, ZONE)
            self.assertIn(ce.hostname(kind, t, ZONE), text)
            low = text.lower()
            for mark in ("arx", "canary", "honey", "decoy", "bait", "señuelo"):
                self.assertNotIn(mark, low, (kind, mark))
            self.assertEqual(text, ce.content(kind, KEY, t, ZONE))   # determinista
            self.assertEqual(ce.parse_label(ce.hostname(kind, t, ZONE), ZONE), t)

    def test_s3_is_a_named_profile_with_endpoint(self):
        t = ce.token_for(KEY, 0, 0)
        cp = configparser.ConfigParser()
        cp.read_string(ce.content("s3", KEY, t, ZONE))
        self.assertEqual(cp.sections(), ["backup"])   # nunca [default]: `aws configure` no lo toca
        self.assertEqual(cp["backup"]["endpoint_url"], f"https://{t}.{ZONE}")
        self.assertRegex(cp["backup"]["aws_access_key_id"], r"^[0-9a-f]{32}$")
        self.assertRegex(cp["backup"]["aws_secret_access_key"], r"^[0-9a-f]{64}$")

    def test_npm_is_scoped_and_kube_has_no_ca(self):
        t = ce.token_for(KEY, 0, 0)
        npm = ce.content("npm", KEY, t, ZONE)
        self.assertNotIn("\nregistry=", "\n" + npm)   # un registro sin ámbito desviaría todo npm del dueño
        self.assertIn("@internal:registry=", npm)
        kube = ce.content("kube", KEY, t, ZONE)
        self.assertNotIn("certificate-authority", kube)
        jwt = kube.split("token: ", 1)[1].strip()
        head = json.loads(base64.urlsafe_b64decode(jwt.split(".")[0] + "=="))
        self.assertEqual(head["alg"], "RS256")

    def test_credentials_differ_between_canaries(self):
        a = ce.content("git", KEY, ce.token_for(KEY, 0, 0), ZONE)
        b = ce.content("git", KEY, ce.token_for(KEY, 0, 1), ZONE)
        self.assertNotEqual(a.split("@")[0], b.split("@")[0])


class Names(unittest.TestCase):
    def test_zones(self):
        for z in ("example-echo.net", "a.b.example.org", "x1.io"):
            self.assertTrue(ce.valid_zone(z), z)
        for z in ("", "net", "Example.net", "*.example.net", "1.2.3.4", "a..b", "-a.net", "a-.net", "a.net.",
                  "x" * 64 + ".net", None, 5, "exa mple.net"):
            self.assertFalse(ce.valid_zone(z), z)

    def test_labels_from_vectors(self):
        v = json.loads(VECTORS.read_text())
        for case in v["labels"]:
            self.assertEqual(ce.parse_label(case["host"], case["zone"]), case["token"], case["host"])
        t0 = v["tokens"][0]["token"]
        self.assertEqual(sum(1 for c in v["labels"] if c["token"] == t0), 7)   # el prefijo es de 1 a 8 cualesquiera


class Echo(unittest.TestCase):
    def _seal(self, plain: dict, tid: str, hid: str, token: str, net="lab"):
        blob = sealbox.seal_to(bytes.fromhex(ce.box_public(KEY, token)), consensus.canonical(plain),
                               ce.echo_aad(net, tid, hid))
        return base64.b64encode(blob).decode()

    def _plain(self, tid, hid, over=None):
        return {**{"ctx": "arx-canary-echo-v1", "v": 1, "net": "lab", "tid": tid, "hid": hid, "at": 1765000000,
                   "via": "http"}, **(over or {})}

    def test_roundtrip_and_bindings(self):
        t = ce.token_for(KEY, 0, 0)
        tid, hid = ce.tid_for(t), "ab" * 16
        s = self._seal(self._plain(tid, hid), tid, hid, t)
        self.assertEqual(ce.open_echo(s, KEY, t, "lab", tid, hid)["at"], 1765000000)
        self.assertIsNone(ce.open_echo(s, KEY, t, "lab", tid, "cd" * 16))      # otro hid: no abre (AAD)
        self.assertIsNone(ce.open_echo(s, KEY, t, "prod", tid, hid))           # otra red
        t2 = ce.token_for(KEY, 0, 1)
        self.assertIsNone(ce.open_echo(s, KEY, t2, "lab", ce.tid_for(t2), hid))   # otro canario
        raw = bytearray(base64.b64decode(s))
        raw[40] ^= 1
        self.assertIsNone(ce.open_echo(base64.b64encode(bytes(raw)).decode(), KEY, t, "lab", tid, hid))

    def test_inner_fields_must_match_entry(self):
        t = ce.token_for(KEY, 0, 0)
        tid, hid = ce.tid_for(t), "ab" * 16
        for over in ({"tid": "00" * 32}, {"hid": "ee" * 16}, {"v": 2}, {"via": "smtp"}, {"at": "1"},
                     {"ctx": "arx-canary-echo-v2"}):
            s = self._seal(self._plain(tid, hid, over), tid, hid, t)
            self.assertIsNone(ce.open_echo(s, KEY, t, "lab", tid, hid), over)
        self.assertIsNone(ce.open_echo("x" * (ce.SEALED_MAX + 1), KEY, t, "lab", tid, hid))
        self.assertIsNone(ce.open_echo("no-base64!", KEY, t, "lab", tid, hid))


if __name__ == "__main__":
    unittest.main()
