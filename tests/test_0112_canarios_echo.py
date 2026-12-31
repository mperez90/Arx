"""0.1.2 · canarios (idea A), protocolo v2: el eco externo desde el host. Registro antes que fichero (con r y prueba de
trabajo), plantar sin romper nada del dueño, el canal firmado (cadena maestra → llave «red» → índice → páginas por
pubid), antirrepetición, frescura, origen y gravedad, un aviso por episodio, la historia con lo visto en local, la llave
(sellada, recordada por cebo, huella), rotar, el clon, y las PoC de la revisión de la pista como regresiones.

El Worker real es JavaScript (tools/network-worker): aquí el sobre lo sella `sealbox.seal_to`, que da los mismos bytes
que el del Worker (vectores compartidos en tests/vectors/canary.json)."""
import base64
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from _nohost import no_installed_arx  # noqa: E402
from arx import consensus, ed25519, jury, sealbox, tpmseal  # noqa: E402
from arx.modules import canaries, canaryecho as ce, canaryops  # noqa: E402

ZONE = "example-echo.net"
URL = "https://w.example"
BITS = 4


def _key(i: int) -> tuple[bytes, str]:
    s = (i + 7100).to_bytes(4, "big") * 8
    return s, ed25519.public_key(s).hex()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        cli = mock.patch.dict(canaryops._cli, {"on": False})   # aquí se es el guardián, no una orden de otra prueba
        cli.start()
        self.addCleanup(cli.stop)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            os.makedirs(os.environ[k], exist_ok=True)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.home = os.path.join(self.tmp, "home", "alice")
        self.home2 = os.path.join(self.tmp, "home", "bob")
        os.makedirs(self.home)
        os.makedirs(self.home2)
        self.cfg = {"network": {"net": "lab"}, "canaries": {"echo_url": URL, "echo_pow_bits": BITS}}
        self.master_sec, self.master_pk = _key(1)
        self.net_sec, self.net_pk = _key(2)
        self.now = time.time()
        self.serial = 100
        self.zones = [ZONE]
        self.files: dict[str, bytes] = {}
        self.registered: dict[str, str] = {}
        self.posts: list[dict] = []
        self.post_fails = False
        self.conflict: set[str] = set()
        self.echoes: list[dict] = []
        self.drops: list[dict] = []
        self.fetched: list[str] = []
        self.urls: list[str] = []
        self.relay = None
        tpmseal._state["available"] = False
        for p in (mock.patch.object(ce, "_machine", return_value="m1"),
                  mock.patch("arx.modules.sensors.ensure_audit_rules", return_value=True),
                  mock.patch("arx.modules.canaryecho._web_roots", return_value=[])):
            p.start()
            self.addCleanup(p.stop)

    # ── un Worker y una autoridad de prueba ──────────────────────────────────
    def post(self, url, body):
        if self.post_fails:
            raise OSError("no route")
        self.posts.append({"url": url, "body": body})
        assert body["ctx"] == "arx-canary-reg-v2"
        items = []
        for it in body["items"]:
            r = bytes.fromhex(it["r"])
            pubid = ce.pubid_of(r)
            if pubid in self.conflict:
                items.append({"pubid": pubid, "status": "conflict"})
                continue
            if pubid not in self.registered and not ce.pow_ok(r, it.get("pow", ""), BITS):
                items.append({"pubid": pubid, "status": "work"})
                continue
            have = self.registered.setdefault(pubid, it["box"])
            items.append({"pubid": pubid, "status": "ok" if have == it["box"] else "conflict"})
        return 200, {"ok": True, "items": items, "you": "198.51.100.7"}

    def fetch(self, url):
        name = url.rsplit("/", 1)[-1]
        self.fetched.append(name)
        self.urls.append(url)
        if name not in self.files:
            raise OSError("404")
        return self.files[name]

    def delegation(self, net="lab", key=None):
        nb = datetime.fromtimestamp(self.now, timezone.utc) - timedelta(days=1)
        return consensus.seal({"kind": "network-delegation", "network_key": key or self.net_pk, "serial": 1,
                               "net": net, "not_before": nb.isoformat(), "not_after": (nb + timedelta(days=20)).isoformat()},
                              self.master_sec)

    def publish(self, net="lab", serial=None, issued=None, signer=None, zones="__default__", buckets=1):
        serial = self.serial if serial is None else serial
        pages = []
        for b in range(buckets):
            ents = sorted((e for e in self.echoes if jury.bucket(e["pubid"], buckets) == b), key=lambda e: e["hid"])
            drops = [d for d in self.drops if jury.bucket(d["pubid"], buckets) == b]
            pages.append(jury.canonical({"ctx": "arx-canary-page-v2", "net": net, "bucket": b, "buckets": buckets,
                                         "echoes": ents, "drops": drops}))
        idx = {"ctx": "arx-canary-feed-v2", "kind": "canary-feed", "net": net, "serial": serial,
               "issued": datetime.fromtimestamp(issued or self.now, timezone.utc).isoformat(), "buckets": buckets,
               "pages": [hashlib.sha256(p).hexdigest() for p in pages], "pow_bits": BITS}
        if zones:
            idx["zones"] = self.zones if zones == "__default__" else zones
        if self.relay:
            idx["relay"] = self.relay
        self.files = {"canary.json": json.dumps({"delegation": self.delegation(net),
                                                  "canary": consensus.seal(idx, signer or self.net_sec)}).encode()}
        for b, p in enumerate(pages):
            self.files[f"canary-{b + 1}.json"] = p

    def echo(self, c, at=None, via="http", hid=None, box=None, **fields):
        """Un eco como lo sella el Worker: para la caja REGISTRADA del canario."""
        e = c["echo"] if "echo" in c else c
        pubid = e["pubid"]
        hid = hid or os.urandom(16).hex()
        plain = {"ctx": "arx-canary-echo-v2", "v": 2, "net": "lab", "pubid": pubid, "hid": hid,
                 "at": int(at or self.now - 60), "via": via, "client": "aws", **fields}
        blob = sealbox.seal_to(bytes.fromhex(box or e["box"]), consensus.canonical(plain),
                               ce.echo_aad("lab", pubid, hid))
        entry = {"pubid": pubid, "hid": hid, "at": plain["at"], "sealed": base64.b64encode(blob).decode()}
        self.echoes.append(entry)
        return entry

    def sync(self, **kw):
        return ce.sync(self.cfg, post=self.post, fetch=self.fetch, now=kw.pop("now", self.now),
                       master=self.master_pk, **kw)

    def plant(self, homes=None):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant(homes or [self.home])
        self.publish()
        return self.sync()

    def echo_canaries(self):
        return [c for c in canaries._load().get("canaries", []) if c.get("echo")]

    def run_echoes(self, now=None):
        self.serial += 1
        self.publish(issued=now)
        self.sync(now=now or self.now)
        return [x for x in ce.findings(now=now or self.now) if x["kind"] == "canary_echo"]


class Planting(Base):
    def test_file_only_after_registration_with_r_and_work(self):
        self.post_fails = True
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.publish()
        self.assertEqual(self.sync()["planted"], 0)
        pend = ce.load()["pending"]
        self.assertFalse(os.path.lexists(pend[0]["path"]))
        self.post_fails = False
        self.assertEqual(self.sync()["planted"], 1)
        c = self.echo_canaries()[0]
        r = ce.reg_secret(ce.key_for(c["echo"]["kid"]), c["echo"]["epoch"], c["echo"]["slot"])
        with open(c["path"]) as f:
            self.assertIn(f"{ce.token_of(r)}.{ZONE}", f.read())
        # lo que salió: r, caja y la prueba de trabajo; nada del host
        sent = self.posts[-1]["body"]["items"][0]
        self.assertEqual(set(sent), {"r", "box", "pow"})
        self.assertTrue(ce.pow_ok(r, sent["pow"], BITS))
        for leak in (self.home, "alice"):
            self.assertNotIn(leak, json.dumps(self.posts))
        # R5: en canaries.json no hay tokens ni r
        dump = json.dumps(canaries._load())
        self.assertNotIn(ce.token_of(r), dump)
        self.assertNotIn(r.hex(), dump)

    def test_no_zone_no_registration_and_zones_spread(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.publish(zones=None)
        self.sync()
        self.assertEqual(self.posts, [])
        self.zones = ["one-echo.net", "two-echo.org", "three-echo.io"]
        self.publish()
        self.sync()
        c = self.echo_canaries()[0]
        self.assertIn(c["echo"]["zone"], self.zones)
        self.assertIn(c["echo"]["zone"], open(c["path"]).read())

    def test_conflict_on_a_new_canary_drops_it(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.conflict.add(ce.load()["pending"][0]["pubid"])
        self.publish()
        self.sync()
        self.assertEqual(self.echo_canaries(), [])
        self.assertEqual(ce.load()["pending"], [])

    def test_kinds_rotate_and_files_are_owned_0600(self):
        self.plant([self.home, self.home2])
        cs = self.echo_canaries()
        self.assertEqual([c["echo"]["kind"] for c in cs], ["s3", "env"])
        for c in cs:
            st = os.stat(c["path"])
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.home, ".aws")).st_mode), 0o700)

    def test_never_touches_what_exists_nor_follows_links(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        os.symlink(outside, os.path.join(self.home, ".aws"))
        self.assertIsNone(ce.write_decoy(self.home, "s3", "x"))
        self.assertEqual(os.listdir(outside), [])
        with open(os.path.join(self.home2, ".env.production"), "w") as f:
            f.write("REAL=1\n")
        self.assertIsNone(ce.write_decoy(self.home2, "env", "x"))
        os.symlink("/etc/passwd", os.path.join(self.home2, ".npmrc.bak"))
        self.assertIsNone(ce.write_decoy(self.home2, "npm", "x"))

    def test_h12_a_directory_swapped_after_mkdir_is_not_chowned(self):
        """PoC H12: entre mkdir(~/.aws) y su open, el dueño cambia el directorio recién creado por otro (con algo
        dentro): no se le cambia el dueño ni se escribe dentro."""
        foreign = os.path.join(self.home, "root-owned-dir")
        os.mkdir(foreign, 0o700)
        open(os.path.join(foreign, "secret"), "w").close()
        real_mkdir = os.mkdir
        chowned = []

        def racing_mkdir(name, mode=0o777, *, dir_fd=None):
            real_mkdir(name, mode, dir_fd=dir_fd)
            if name == ".aws":
                os.rmdir(name, dir_fd=dir_fd)
                os.rename(foreign, os.path.join(self.home, ".aws"))
        real_fchown = os.fchown
        with mock.patch("os.mkdir", racing_mkdir), \
                mock.patch("os.fchown", lambda fd, u, g: (chowned.append(os.fstat(fd).st_ino), real_fchown(fd, u, g))):
            rec = ce.write_decoy(self.home, "s3", "[backup]\n")
        self.assertIsNone(rec)
        self.assertEqual(chowned, [])
        self.assertEqual(sorted(os.listdir(os.path.join(self.home, ".aws"))), ["secret"])

    def test_h17_never_in_a_web_root(self):
        with mock.patch("arx.modules.canaryecho._web_roots", return_value=[self.home2]):
            added = ce.plan([self.home, self.home2])
        self.assertEqual([p["home"] for p in added], [self.home])

    def test_one_per_home_and_a_cap(self):
        self.plant([self.home])
        self.assertEqual(ce.plan([self.home]), [])
        homes = []
        for i in range(ce.MAX_LIVE + 3):
            h = os.path.join(self.tmp, "h", str(i))
            os.makedirs(h)
            homes.append(h)
        ce.plan(homes)
        self.assertEqual(len(ce.load()["pending"]), ce.MAX_LIVE - 1)


class Channel(Base):
    def setUp(self):
        super().setUp()
        self.plant([self.home])
        self.c = self.echo_canaries()[0]

    def test_a_good_echo_becomes_a_critical_finding(self):
        self.echo(self.c, asn=14061, asorg="DigitalOcean, LLC", country="DE", ip="203.0.113.9", ua="aws-cli/2.15.0")
        f = self.run_echoes()
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("AS14061", f[0]["detail"])
        self.assertEqual(f[0]["target"]["from_ip"], "203.0.113.9")
        self.assertNotIn("ip", f[0]["target"])
        self.assertIn("no se vio", f[0]["why"])

    def test_chain_must_hold(self):
        self.echo(self.c, ip="203.0.113.9")
        for why, kw in {"otra llave": dict(signer=_key(9)[0]), "otra red": dict(net="prod"),
                        "del futuro": dict(issued=self.now + 3600)}.items():
            self.serial += 1
            self.publish(**kw)
            r = self.sync()
            self.assertFalse(r["ok"], why)
            self.assertEqual(r["echoes"], 0, why)
        self.publish(serial=1)
        self.assertFalse(self.sync()["ok"])
        self.serial += 1
        self.publish()
        self.files["canary-1.json"] = self.files["canary-1.json"].replace(b'"echoes":[', b'"echoes":[ ')
        self.assertEqual(self.sync()["echoes"], 0)
        self.publish()
        self.assertEqual(self.sync()["echoes"], 1)

    def test_antireplay_window_and_bindings(self):
        e = self.echo(self.c, ip="203.0.113.9")
        self.serial += 1
        self.publish()
        self.assertEqual(self.sync()["echoes"], 1)
        self.serial += 1
        self.echoes.append(dict(e))   # el mismo hid, otra vez en otra página
        self.echo(self.c, at=self.now - 9 * 86400)
        self.echoes.append(dict(e, hid=os.urandom(16).hex()))   # copiado a otra entrada: no abre (AAD)
        self.publish()
        self.assertEqual(self.sync()["echoes"], 0)
        self.assertGreaterEqual(ce.load().get("rejected", 0), 1)

    def test_h9_pages_are_fetched_only_when_they_change(self):
        """PoC H9: con el mismo índice, la página no se vuelve a bajar en cada vuelta."""
        for i in range(3):
            self.serial += 1
            self.publish()   # índice refirmado (otro serial), páginas iguales
            self.sync(now=self.now + 900 * (i + 1))
        self.assertLessEqual(self.fetched.count("canary-1.json"), 1)
        self.echo(self.c, ip="203.0.113.9")
        self.serial += 1
        self.publish()
        self.assertEqual(self.sync(now=self.now + 4000)["echoes"], 1)   # cambió: se baja

    def test_only_my_buckets_are_fetched(self):
        self.serial += 1
        self.echo(self.c, ip="203.0.113.9")
        self.publish(buckets=4)
        self.fetched.clear()
        self.assertEqual(self.sync()["echoes"], 1)
        self.assertEqual([u for u in self.fetched if "canary-" in u],
                         [f"canary-{jury.bucket(self.c['echo']['pubid'], 4) + 1}.json"])

    def test_h8_a_frozen_channel_warns_med_then_high(self):
        """PoC H8: un índice congelado (de hace 60 días) se acepta para abrir ecos, pero el canal parado avisa."""
        self.publish(issued=self.now - 60 * 86400, serial=self.serial)
        st = ce.load()
        st["fresh_at"] = self.now - 7 * 3600
        ce._save(st)
        f = [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo_stale"]
        self.assertEqual(f[0]["sev"], "med")
        f = [x for x in ce.findings(now=self.now + 30 * 3600) if x["kind"] == "canary_echo_stale"]
        self.assertEqual(f[0]["sev"], "high")
        self.serial += 1
        self.publish(issued=self.now + 30 * 3600 - 60)
        self.sync(now=self.now + 30 * 3600)
        self.assertEqual([x for x in ce.findings(now=self.now + 30 * 3600) if x["kind"] == "canary_echo_stale"], [])

    def test_h15_a_persistent_rejection_is_one_incident(self):
        recorded = []
        with mock.patch("arx.modules.response.record", side_effect=lambda f: recorded.append(f)):
            for i in range(4):
                self.serial += 1
                self.publish(signer=_key(9)[0])
                self.sync(now=self.now + 900 * i)
        self.assertEqual(len([x for x in recorded if x.get("kind") == "vaccine_rejected"]), 1)

    def test_h2_relay_drops_are_told(self):
        self.drops = [{"pubid": self.c["echo"]["pubid"], "day": int(self.now // 86400), "n": 7}]
        self.serial += 1
        self.publish()
        self.sync()
        f = [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo_flooded"]
        self.assertEqual(f[0]["target"]["dropped"], 7)
        self.assertEqual(f[0]["sev"], "high")


class Severity(Base):
    def setUp(self):
        super().setUp()
        self.plant([self.home])
        self.c = self.echo_canaries()[0]

    def test_r3_own_host_without_a_local_read_is_high(self):
        """PoC R3: desde la IP del propio host y SIN lectura vista aquí: alto (mismo NAT o Arx cegado), con historia."""
        self.echo(self.c, ip="198.51.100.7")
        f = self.run_echoes()
        self.assertEqual((f[0]["target"]["origin"], f[0]["sev"]), ("self", "high"))

    def test_own_host_after_a_local_read_is_low(self):
        cs = canaries._load()
        cs["canaries"][-1]["local"] = [{"what": "read", "at": int(self.now - 600)}]
        canaries._save(cs)
        self.echo(self.c, ip="198.51.100.7")
        self.assertEqual(self.run_echoes()[0]["sev"], "low")

    def test_h11_egress_is_learned_from_every_index_fetch(self):
        """PoC H11: la IP de salida cambió (dinámica): el índice la trae (x-arx-you) y el escáner propio no es crítico."""
        fams = []

        def fetch_index(url, fam):
            fams.append(fam)
            return self.files["canary.json"], "198.51.100.99"
        self.echo(self.c, ip="198.51.100.99", client="http", ua="curl/8.5")
        self.serial += 1
        self.publish()
        ce.sync(self.cfg, post=self.post, fetch=self.fetch, fetch_index=fetch_index, now=self.now + 3600,
                master=self.master_pk)
        ce.sync(self.cfg, post=self.post, fetch=self.fetch, fetch_index=fetch_index, now=self.now + 7200,
                master=self.master_pk)
        f = [x for x in ce.findings(now=self.now + 7201) if x["kind"] == "canary_echo"]
        self.assertEqual(f[0]["target"]["origin"], "self")
        self.assertNotEqual(fams[0], fams[1])   # una vuelta por IPv4 y otra por IPv6

    def test_b2_trust_is_never_wider_than_a_16_or_a_32(self):
        for bad in ("10.0.0.0/8", "0.0.0.0/0", "2001:db8::/16", "1.2.3"):
            self.assertFalse(ce.trust(bad), bad)
        for good in ("AS64512", "203.0.113.0/24", "198.51.0.0/16", "2001:db8::/32"):
            self.assertTrue(ce.trust(good), good)
        self.assertEqual(len(ce._trust_list({"trust": ["10.0.0.0/8", "203.0.113.0/24", "AS1"]})), 2)

    def test_x1_a_root_python_named_arx_is_not_arx(self):
        """PoC X1 (verificación final): un proceso root que se llama «arx» bajo python (prctl o un enlace) NO es Arx: su
        lectura de un cebo cuenta y su lectura de la llave avisa. Lo propio es solo el pid del guardián."""
        t = int(self.now)
        spoof = [f'type=SYSCALL msg=audit({t}.0:9): arch=c000003e syscall=257 success=yes a2=241 pid={os.getpid() + 1} '
                 f'auid=1000 uid=0 ses=3 comm="arx" exe="/usr/bin/python3.12" key="arx_canary"',
                 f'type=PATH msg=audit({t}.0:9): item=1 name="{self.c["path"]}" nametype=CREATE']
        self.assertFalse(canaries.own_event(canaries.audit_fields(spoof)))
        exe = os.path.realpath(sys.executable)
        for ppid, prog, mine in ((os.getpid(), exe, True), (os.getpid(), "/usr/bin/cat", False), (os.getpid() + 7, exe, False)):
            ev = [spoof[0].replace(" auid=", f" ppid={ppid} auid=").replace("/usr/bin/python3.12", prog), spoof[1]]
            self.assertEqual(canaries.own_event(canaries.audit_fields(ev)), mine, "solo su auxiliar de ficheros")
        canaries.note_audit([spoof])
        self.assertEqual(self.echo_canaries()[0]["local"][-1]["what"], "modified")
        key = [spoof[0].replace('key="arx_canary"', 'key="arx_canarykey"').replace("a2=241", "a2=0"),
               f'type=PATH msg=audit({t}.0:9): item=0 name="{ce._keys_path()}" nametype=NORMAL']
        self.assertEqual([f["kind"] for f in ce.note_key_read([key], now=self.now)], ["canary_key_read"])

    def test_h16_a_scanner_is_critical_unless_trusted(self):
        self.echo(self.c, ip="203.0.113.50", client="scanner", ua="TruffleHog", asn=64512)
        f = self.run_echoes()
        self.assertEqual(f[0]["sev"], "crit")
        self.assertEqual(f[0]["target"]["origin"], "scanner")
        self.cfg["canaries"]["trust"] = ["AS64512"]
        self.echo(self.c, ip="203.0.113.50", client="scanner", ua="TruffleHog", asn=64512, at=self.now - 30)
        f = self.run_echoes()
        self.assertIn("med", [x["sev"] for x in f if x["target"]["origin"] == "trusted"])

    def test_dns_is_high_and_folds_into_http(self):
        self.echo(self.c, via="dns", client="dns", qtype="A", colo="FRA", at=self.now - 3600)
        self.assertEqual([x["sev"] for x in self.run_echoes()], ["high"])
        self.echo(self.c, via="dns", client="dns", at=self.now - 100)
        self.echo(self.c, ip="203.0.113.9", asn=64500, at=self.now - 30)
        f = self.run_echoes()
        self.assertEqual(sorted(x["target"]["origin"] for x in f), ["dns", "outside"])

    def test_one_use_one_alert_and_h15_episodes(self):
        for i in range(12):
            self.echo(self.c, ip=f"203.0.113.{i + 1}", asn=64500, at=self.now - 600 + i)
        self.echo(self.c, ip="192.0.2.1", asn=64999)
        f = self.run_echoes()
        self.assertEqual(len(f), 2)
        self.assertEqual(max(x["target"]["uses"] for x in f), 12)
        # el mismo origen dos días después es OTRO episodio: otro aviso
        self.echo(self.c, ip="203.0.113.1", asn=64500, at=self.now + 2 * 86400)
        f = self.run_echoes(now=self.now + 2 * 86400 + 60)
        self.assertEqual(len([x for x in f if x["target"].get("asn") == 64500]), 2)

    def test_story_cites_the_local_read_and_decision5_names_the_account(self):
        import pwd
        me = pwd.getpwuid(os.getuid()).pw_name
        t = int(self.now) - 300
        a = f"msg=audit({t}.123:9001)"
        rel = os.path.relpath(self.c["path"], self.home)
        ev = [f'type=SYSCALL {a}: arch=c000003e syscall=257 success=yes exit=3 a0=ffffff9c a1=1 a2=0 '
              f'pid=999999 auid={os.getuid()} uid=0 ses=42 comm="cat" exe="/usr/bin/cat" key="arx_canary"',
              f'type=CWD {a}: cwd="{self.home}"',
              f'type=PATH {a}: item=0 name="{rel}" inode=1 dev=08:01 mode=0100600 nametype=NORMAL']
        with mock.patch("arx.modules.canaries._session_origin", return_value="198.18.7.7"):   # su sesión SSH
            canaries.note_audit([ev])
        rec = self.echo_canaries()[0]
        self.assertEqual(rec["local"][0]["what"], "read")
        self.assertEqual(rec["local"][0]["user"], me)
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        f = self.run_echoes()[0]
        self.assertIn(f"por {me} (/usr/bin/cat)", f["why"])
        self.assertEqual(f["target"]["user"], me)
        from arx.modules import intrusion
        self.assertEqual(intrusion.signal_of(f), ("canary", 3))
        self.assertEqual(intrusion.actor_of(f), (me, ["198.18.7.7"]))

    def test_t3_attribution_needs_a_login_session(self):
        """T3: sin sesión de entrada (auid/ses de auditd) no hay cuenta; sin ligarla a su origen SSH, solo evidencia."""
        import pwd
        me = pwd.getpwuid(os.getuid()).pw_name
        t = int(self.now) - 300

        def ev(serial, extra):
            a = f"msg=audit({t + serial}.0:{serial})"
            return [f'type=SYSCALL {a}: arch=c000003e syscall=257 success=yes a2=0 pid=5{serial} uid=0 {extra} '
                    f'comm="cat" exe="/usr/bin/cat" key="arx_canary"',
                    f'type=PATH {a}: item=0 name="{self.c["path"]}" nametype=NORMAL']
        canaries.note_audit([ev(1, "auid=4294967295 ses=4294967295")])   # un demonio: lectura, sin cuenta
        self.assertNotIn("user", self.echo_canaries()[0]["local"][-1])
        with mock.patch("arx.modules.canaries._session_origin", return_value=None):
            canaries.note_audit([ev(20, f"auid={os.getuid()} ses=7")])    # sesión sin origen SSH ligado
        self.assertEqual(self.echo_canaries()[0]["local"][-1]["user"], me)
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        f = self.run_echoes()[0]
        from arx.modules import intrusion
        self.assertEqual(intrusion.signal_of(f), ("canary", 2))         # evidencia, no clase grave
        sig = [{"cls": "canary", "sev": 2, "kind": "canary_echo"}, {"cls": "access", "sev": 2, "kind": "login_users"}]
        self.assertFalse(intrusion.confirmed(sig, "user"))

    def test_h13_own_pid_writes_and_sweeps(self):
        t = int(self.now) - 300
        base = f'arch=c000003e success=yes exit=3 auid={os.getuid()} uid=0 comm="x" exe="/usr/bin/x" key="arx_canary"'

        def ev(serial, syscall, a2, pid, exe="/usr/bin/x", path=None):
            a = f"msg=audit({t + serial}.0:{serial})"
            return [f'type=SYSCALL {a}: syscall={syscall} a1=0 a2={a2} pid={pid} ' + base.replace("/usr/bin/x", exe),
                    f'type=PATH {a}: item=0 name="{path or self.c["path"]}" inode=1 nametype=NORMAL']
        canaries.note_audit([ev(1, 257, "0", os.getpid())])               # el propio Arx: nada
        self.assertEqual(self.echo_canaries()[0].get("local"), None)
        canaries.note_audit([ev(2, 257, "241", 4242)])                    # O_WRONLY|O_CREAT|O_TRUNC: escritura
        self.assertEqual(self.echo_canaries()[0]["local"][-1]["what"], "modified")
        canaries.note_audit([ev(3, 268, "0", 4242)])                      # fchmodat: atributos
        self.assertEqual(self.echo_canaries()[0]["local"][-1]["what"], "touched")
        canaries.note_audit([ev(4, 257, "0", 5555, exe="/usr/bin/rsync")])   # un respaldo: barrido
        self.assertTrue(self.echo_canaries()[0]["local"][-1].get("sweep"))
        # y el aviso local de auditd no sale por lo que hace el propio Arx
        from arx.modules import sensors
        with mock.patch.object(sensors, "_audit_new", side_effect=lambda k: [ev(5, 257, "0", os.getpid())]
                               if k == "arx_canary" else []), mock.patch.object(sensors, "_audit_text_raw",
                                                                                 side_effect=lambda evs: ["x"] * len(evs)):
            got = [x for x in sensors.read_auditd_events() if x.get("kind") == "canary"] \
                if hasattr(sensors, "read_auditd_events") else []
        self.assertEqual(got, [])
        with mock.patch.object(sensors, "_audit_new", side_effect=lambda k: [ev(6, 257, "0", 4242)]
                               if k == "arx_canary" else []), mock.patch.object(sensors, "_audit_text_raw",
                                                                                 side_effect=lambda evs: ["x"] * len(evs)):
            got = [x for x in sensors.read_auditd_events() if x.get("kind") == "canary"]
        self.assertEqual(len(got), 1)   # el de otro proceso, sí

    def test_live_connection_is_told_never_blocked(self):
        conns = [{"state": "ESTABLISHED", "remote_ip": "203.0.113.9", "local_port": 22, "exe": "/usr/sbin/sshd"}]
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        with mock.patch("arx.modules.recon.connection_owners", return_value=conns):
            f = self.run_echoes()[0]
        self.assertIn("arx block 203.0.113.9", f["why"])
        from arx.modules import response
        self.assertEqual(response.classify(f)["tier"], 0)


class Keys(Base):
    def test_h5_new_key_keeps_the_missing_bait_listening(self):
        """PoC H5: el intruso se llevó el cebo y lo borró; rotate --new-key no le quita el eco."""
        self.plant()
        [c] = self.echo_canaries()
        os.unlink(c["path"])
        r = ce.rotate(new_key=True, now=self.now)
        self.assertEqual(r["kept"], 1)
        self.echo(c)
        self.serial += 1
        self.publish()
        self.assertEqual(self.sync(now=self.now + 1)["echoes"], 1)
        self.assertTrue([f for f in ce.findings(now=self.now + 2) if f["kind"] == "canary_echo"])

    def test_h5_retired_baits_listen_with_their_own_key(self):
        self.plant()
        [old] = self.echo_canaries()
        ce.rotate(new_key=True, now=self.now)
        self.publish()
        self.sync()
        self.echo(old, ip="203.0.113.9", asn=64500)
        self.serial += 1
        self.publish()
        self.assertEqual(self.sync()["echoes"], 1)
        self.assertIn("rotado", [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo"][0]["why"])

    def test_h6_a_deleted_key_is_reported_not_silent(self):
        """PoC H6: borrar canary.keys apagaba en silencio todos los ecos."""
        self.plant()
        [c] = self.echo_canaries()
        os.unlink(ce._keys_path())
        self.echo(c)
        self.serial += 1
        self.publish()
        self.sync(now=self.now + 1)
        f = [x for x in ce.findings(now=self.now + 2) if x["kind"] == "canary_echo_key"]
        self.assertEqual(f[0]["sev"], "high")

    def test_the_key_is_one_even_when_created_at_once(self):
        import threading
        got, barrier = [], threading.Barrier(8)

        def make():
            barrier.wait()
            got.append(ce.current_key())
        threads = [threading.Thread(target=make) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len({k for _, k in got}), 1)

    def _tpm(self, fail_create=None):
        """Fusión con L3: tpmseal habla con el TPM él mismo (ya no con systemd-creds): un TPM de mentira con su
        criptografía (tests/_tpm2fake.py). `fail_create`: mientras devuelva True, TPM2_Create falla."""
        import contextlib
        import struct
        from _tpm2fake import FakeTPM2
        fake = FakeTPM2()

        def raw(_t, cmd):
            if fail_create is not None and fail_create() and struct.unpack(">I", cmd[6:10])[0] == tpmseal.CC_CREATE:
                return struct.pack(">HII", tpmseal.TPM_ST_NO_SESSIONS, 10, 0x101)
            return fake.raw(cmd)
        st = contextlib.ExitStack()
        st.enter_context(mock.patch.object(tpmseal, "TEST_DEVICE", "/dev/fake-tpmrm0"))
        st.enter_context(mock.patch.object(tpmseal._Tpm, "__enter__", lambda t: t))
        st.enter_context(mock.patch.object(tpmseal._Tpm, "_raw", raw))
        st.enter_context(mock.patch.dict(tpmseal._busy, {"until": 0.0}))   # lo que dejó otra prueba no cuenta aquí
        # el llavero lo sella y lo abre el gate (el único que lee tpm-auth.key): aquí, su respuesta en el mismo proceso
        from arx.modules import selfprotect
        in_gate = self._in_gate = threading.local()
        real_auth = tpmseal._auth_value

        def gate(req, timeout=None, limit=None, **_k):
            if req.get("op") == "manifest":                    # sin manifiesto del estado: aquí solo se mira el llavero
                return {"ok": True, "manifest": True, "state": "off"}
            in_gate.on = True
            try:
                return selfprotect.ring_answer(req)
            finally:
                in_gate.on = False

        def auth(create):
            assert getattr(in_gate, "on", False), "tpm-auth.key, leída fuera del gate"
            return real_auth(create)
        st.enter_context(mock.patch.object(selfprotect, "ask_gate", gate))
        st.enter_context(mock.patch.object(tpmseal, "_auth_value", auth))
        return st

    def test_r5_tpm_sealing_when_available(self):
        with self._tpm():
            tpmseal._state["available"] = None
            self.assertTrue(tpmseal.available())
            kid, k = ce.current_key()
            raw = open(ce._keys_path(), "rb").read()
            self.assertTrue(raw.startswith(b"arx-sealed-v2 tpm2\n"))
            self.assertNotIn(k.hex().encode(), raw)
            self.assertEqual(ce.key_for(kid), k)
        tpmseal._state["available"] = False
        self.assertEqual(ce._keys_mode(open(ce._keys_path(), "rb").read()), "tpm2")

    def test_the_keyring_with_the_tpm_goes_through_the_gate_and_waits_if_it_does_not_answer(self):
        from arx.modules import selfprotect
        with self._tpm():
            tpmseal._state["available"] = None
            kid, k = ce.current_key()
            self.assertEqual(ce.keyring()["mode"], "tpm2")
            ce._ring_cache["stamp"] = None
            with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: None):     # el gate no contesta
                ring = ce.keyring()
                self.assertEqual((ring["keys"], ring["mode"]), ({}, "tpm2"))          # se aplaza: ni abre ni rota
                self.assertIsNone(ce._new_key())
            ce._ring_cache["stamp"] = None
            self.assertEqual(ce.key_for(kid), k)                                      # y vuelve con el gate
        tpmseal._state["available"] = False

    def test_the_gate_opens_only_the_canary_keyring(self):
        from arx.modules import selfprotect
        with self._tpm():
            tpmseal._state["available"] = None
            self._in_gate.on = True                       # un sobre de otra cosa, sellado por el gate
            other = tpmseal.seal("arx-gate-auth", b"x" * 32)
            self._in_gate.on = False
            r = selfprotect.ask_gate({"op": "ring_open", "data": base64.b64encode(other).decode()})
            self.assertEqual(r, {"ok": False, "why": "invalid"})
        tpmseal._state["available"] = False

    def test_t1_the_sealed_keyring_never_downgrades(self):
        """PoC T1: un fallo pasajero del TPM no deja el llavero en claro: se queda el sellado y no hay llave nueva."""
        flag = os.path.join(self.tmp, "tpm-broken")
        with self._tpm(fail_create=lambda: os.path.exists(flag)):
            tpmseal._state["available"] = None
            self.plant()
            kid0 = ce.keyring()["current"]
            self.assertEqual(ce.keyring()["mode"], "tpm2")
            open(flag, "w").close()
            self.assertIsNone(ce._new_key())
            self.assertEqual((ce.keyring()["mode"], ce.keyring()["current"]), ("tpm2", kid0))
            self.assertTrue(open(ce._keys_path(), "rb").read().startswith(b"arx-sealed-v2 tpm2"))
        tpmseal._state["available"] = None

    def test_t1_plain_key_with_a_tpm_is_reported(self):
        self.plant()
        ce._tpm_memo.forget()
        with self._tpm():
            tpmseal._state["available"] = None
            kinds = [f["fp_key"] for f in ce.findings(now=self.now)]
        tpmseal._state["available"] = None
        ce._tpm_memo.forget()
        self.assertIn("canary_echo_key|plain_with_tpm", kinds)
        self.assertFalse(tpmseal._state["available"])   # un «no» no se recuerda como «no»: se vuelve a mirar

    def test_b4_bait_paths_are_not_in_clear_in_the_registry(self):
        self.plant([self.home])
        raw = open(canaries._path()).read()
        self.assertNotIn("credentials.bak", raw)            # el cebo de eco (el local de siempre sigue igual)
        self.assertNotIn(os.path.join(self.home, ".aws") + "/", raw)
        c = self.echo_canaries()[0]
        self.assertTrue(c["path"].endswith("/.aws/credentials.bak"))   # abierto con la llave al leerlo
        self.assertIn(c["path"], canaries.paths())
        self.assertIn(c["path"], canaries.private_paths())
        os.unlink(ce._keys_path())
        ce._ring_cache["stamp"] = None
        locked = [x for x in canaries._load()["canaries"] if x.get("echo")][0]
        self.assertTrue(locked["locked"])
        self.assertEqual([f for f in canaries._check_local()], [])   # sin su llave no se mira (H6 lo avisa)

    def test_r5_plain_without_tpm(self):
        kid, k = ce.current_key()
        self.assertTrue(open(ce._keys_path(), "rb").read().startswith(b"arx-sealed-v1 plain\n"))
        self.assertEqual(stat.S_IMODE(os.stat(ce._keys_path()).st_mode), 0o600)

    def test_r5_a_foreign_read_of_the_plain_key_rotates_once_a_week(self):
        self.plant()
        k0 = ce.current_key()[0]
        t = int(self.now)
        ev = [f'type=SYSCALL msg=audit({t}.0:77): arch=c000003e syscall=257 success=yes a2=0 pid=31337 auid=1000 '
              f'uid=0 comm="cp" exe="/usr/bin/cp" key="arx_canarykey"',
              f'type=PATH msg=audit({t}.0:77): item=0 name="{ce._keys_path()}" nametype=NORMAL']
        f = ce.note_key_read([ev], now=self.now)
        self.assertEqual(f[0]["sev"], "high")
        self.assertNotEqual(ce.current_key()[0], k0)
        k1 = ce.current_key()[0]
        ce.note_key_read([ev], now=self.now + 3600)
        self.assertEqual(ce.current_key()[0], k1)    # no otra vez en la misma semana
        own = [ev[0].replace("pid=31337", f"pid={os.getpid()}"), ev[1]]
        self.assertEqual(ce.note_key_read([own], now=self.now + 9 * 86400), [])   # el propio Arx: nada
        # X4: el registro ya no dice dónde están los cebos (todo cifrado): solo la llave se vigila
        self.assertEqual(ce.key_paths(), [str(ce._keys_path())])

    def test_t4_a_nightly_backup_is_one_high_then_medium_episodes_and_can_be_known(self):
        """PoC T4: 14 noches de un respaldo que lee la llave: un alto y una rotación la primera; después, un medio por
        episodio y sin rotar; marcado como conocido, nada."""
        self.plant()
        sevs, rot = [], 0
        for day in range(14):
            t = int(self.now + day * 86400)
            ev = [f'type=SYSCALL msg=audit({t}.0:5): arch=c000003e syscall=257 success=yes a2=0 pid=4242 '
                  f'auid=4294967295 uid=0 comm="restic" exe="/usr/bin/restic" key="arx_canarykey"',
                  f'type=PATH msg=audit({t}.0:5): item=0 name="{ce._keys_path()}" nametype=NORMAL']
            before = ce.current_key()[0]
            f = ce.note_key_read([ev], now=t)
            sevs.append(f[0]["sev"] if f else None)
            rot += ce.current_key()[0] != before
        self.assertEqual((sevs.count("high"), rot), (1, 1))
        self.assertEqual(sevs.count("med"), 13)
        self.assertIn("known-reader", ce.note_key_read([ev], now=t + 7 * 3600)[0]["why"])
        self.assertTrue(ce.known_reader("/usr/bin/restic"))
        self.assertEqual(ce.note_key_read([ev], now=t + 20 * 3600), [])

    def test_the_keyring_is_read_once_while_unchanged(self):
        ce.current_key()
        ce._ring_cache["stamp"] = None
        opened = []
        real_read = ce._read_keyring
        with mock.patch.object(ce, "_read_keyring", side_effect=lambda: (opened.append(1), real_read())[1]):
            for _ in range(5):
                ce.keyring()
            self.assertEqual(len(opened), 1)
            ce._new_key()                                    # cambió: se vuelve a leer
            ce.keyring()
        self.assertGreaterEqual(len(opened), 2)

    def test_h19_machine_fingerprint_uses_product_uuid(self):
        real_open = open
        files = {"/etc/machine-id": b"m" * 32, "/sys/class/dmi/id/product_uuid": b"uuid-1"}

        def fake_open(path, mode="r", *a, **k):
            if path in files:
                import io
                return io.BytesIO(files[path])
            return real_open(path, mode, *a, **k)
        mock.patch.stopall()
        with mock.patch("builtins.open", fake_open):
            a = ce._machine()
            files["/sys/class/dmi/id/product_uuid"] = b"uuid-2"
            b = ce._machine()
        self.assertNotEqual(a, b)


class Lifecycle(Base):
    def test_hijack_needs_the_state(self):
        self.plant([self.home])
        c = self.echo_canaries()[0]
        self.conflict.add(c["echo"]["pubid"])
        self.sync(now=self.now + ce.RENEW_MAX_S + 1)
        f = [x for x in ce.findings(now=self.now + ce.RENEW_MAX_S + 2) if x["kind"] == "canary_echo_hijack"]
        self.assertEqual(f[0]["sev"], "high")

    def test_h7_renewal_with_jitter(self):
        self.plant([self.home, self.home2])
        renew = [c["echo"]["renew_at"] - c["echo"]["registered_at"] for c in self.echo_canaries()]
        self.assertTrue(all(ce.RENEW_MIN_S <= x <= ce.RENEW_MAX_S for x in renew))
        self.assertNotEqual(renew[0], renew[1])
        n = len(self.posts)
        self.sync(now=self.now + 3600)
        self.assertEqual(len(self.posts), n)
        self.sync(now=self.now + ce.RENEW_MAX_S + 10)
        self.assertEqual(len(self.posts), n + 1)

    def test_rotate_never_deletes_a_changed_bait(self):
        self.plant([self.home])
        c = self.echo_canaries()[0]
        with open(c["path"], "a") as f:
            f.write("# mine\n")
        self.assertEqual(ce.rotate(now=self.now)["kept"], 1)
        self.assertTrue(os.path.exists(c["path"]))

    def test_a_clone_starts_over(self):
        self.plant([self.home])
        old = self.echo_canaries()[0]
        k0 = ce.current_key()[1]
        with mock.patch.object(ce, "_machine", return_value="m2"):
            self.publish()
            self.sync()
            self.publish()
            self.sync()
        self.assertNotEqual(ce.current_key()[1], k0)
        new = self.echo_canaries()
        self.assertEqual(len(new), 1)
        self.assertNotEqual(new[0]["echo"]["pubid"], old["echo"]["pubid"])

    def test_due_only_with_echo_baits(self):
        self.assertFalse(ce.due(self.cfg, now=self.now))
        self.plant([self.home])
        self.assertFalse(ce.due(self.cfg, now=self.now + 10))
        self.assertTrue(ce.due(self.cfg, now=self.now + ce.SYNC_EVERY_S + 1))
        self.assertFalse(ce.due({"canaries": {"echo": False}}, now=self.now + ce.SYNC_EVERY_S + 1))

    def test_disabled_plants_no_echo(self):
        self.cfg["canaries"]["echo"] = False
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.assertEqual(ce.load().get("pending"), None)
        self.assertFalse(os.path.exists(ce._keys_path()))

    def test_h18_audit_rules_failure_does_not_abort(self):
        with mock.patch("arx.modules.sensors.ensure_audit_rules", side_effect=OSError("auditctl")):
            r = self.plant([self.home])
        self.assertEqual(r["planted"], 1)


class Tickets(Base):
    """R1: un host que late en la red pide tickets ciegos en su latido, los recoge, les quita el cegado y da de alta sus
    cebos con ellos (sin prueba de trabajo); la autoridad nunca ve el mensaje que luego se presenta."""

    def setUp(self):
        super().setUp()
        from pathlib import Path
        v = json.loads((Path(__file__).parent / "vectors" / "blindsig.json").read_text())
        self.tkey = {k: int(x, 16) for k, x in v["key"].items()}
        self.jwk = v["jwk"]
        self.seen_msgs = []
        no_installed_arx(self)

    def post(self, url, body):
        if url.endswith("/canary/v1/mytickets"):
            return 200, {"ok": True, "tickets": self.relay_tickets}
        for it in body.get("items") or []:
            if "ticket" in it:
                from arx import blindsig as bs
                msg = base64.b64decode(it["ticket"]["msg"])
                assert bs.verify(bs.public(self.tkey), msg, base64.b64decode(it["ticket"]["sig"]))
                self.seen_msgs.append(msg)
                it["pow"] = ce.pow_nonce(bytes.fromhex(it["r"]), BITS)   # el de prueba no sabe de tickets: se le da trabajo
        return super().post(url, body)

    def test_request_collect_and_use(self):
        from arx import blindsig as bs
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        st = ce.load()
        st["ticket_pk"] = ce._jwk_pk(self.jwk)
        ce._save(st)
        blinded = ce.ticket_requests(self.now)
        self.assertEqual(len(blinded), 4)
        pend = ce.load()["ticket_pending"][0]
        self.assertTrue(base64.b64decode(pend["msg"])[32:].startswith(f"arx-ticket-v1|{int(self.now // 604800)}|"
                                                                      .encode()))
        # la autoridad firma a ciegas lo que ve (el cegado), y el relevo se lo devuelve a este nodo
        self.relay_tickets = [{"h": hashlib.sha256(base64.b64decode(b)).hexdigest(),
                               "sig": base64.b64encode(bs.blind_sign(self.tkey, base64.b64decode(b))).decode()}
                              for b in blinded]
        ident = {"node": "ab" * 32, "secret": b"\x01" * 32}
        self.assertEqual(ce.collect_tickets(ident, "lab", URL, self.post, self.now), 4)
        self.assertEqual(len(ce.load()["tickets"]), 4)
        self.publish()
        r = self.sync()
        self.assertEqual(r["planted"], 1)
        self.assertEqual(len(self.seen_msgs), 1)              # se dio de alta con un ticket
        self.assertEqual(len(ce.load()["tickets"]), 3)
        # W3: a las cuatro semanas ya no valen: el host no los presenta
        self.assertTrue(all(ce._ticket_valid(t, self.now) for t in ce.load()["tickets"]))
        self.assertFalse(any(ce._ticket_valid(t, self.now + 4 * 604800) for t in ce.load()["tickets"]))
        # lo que vio la autoridad (cegado) no es lo que se presentó (el mensaje): no se enlazan
        self.assertNotIn(self.seen_msgs[0], [base64.b64decode(b) for b in blinded])

    def test_w2_tickets_come_from_the_echo_relay_not_the_network(self):
        """W2 «own-account»: el eco puede ir en otra cuenta; la autoridad deja las firmas ciegas en ESE relevo, así que
        el host las recoge donde da de alta sus cebos (canaries.echo_url), no en el relevo de la red."""
        from arx.modules import peers
        cfg = {"network": {"participate": True, "worker_url": "https://red.example/network/v1"},
               "canaries": {"echo_url": "https://eco.example"}, "providers": {"kimi": "kimi-k3"}}
        seen = []
        with mock.patch.object(ce, "collect_tickets", lambda ident, net, url, post, now: seen.append(url) or 0), \
                mock.patch.object(peers, "beat", lambda *a, **k: {"ok": True}):
            peers.participate(cfg, post=lambda url, body: (200, {"ok": True}), fetch=lambda url: b"{}",
                              now=self.now, judge=lambda *a, **k: None, master="")
        self.assertEqual(seen, ["https://eco.example"])

    def test_no_key_no_requests(self):
        self.assertEqual(ce.ticket_requests(self.now), [])
        self.assertEqual(ce.collect_tickets({"node": "ab" * 32, "secret": b"\x01" * 32}, "lab", URL,
                                            lambda *a: (_ for _ in ()).throw(AssertionError("no request")),
                                            self.now), 0)


class Final(Base):
    """Verificación final de la pista (2120c99): X1 (Arx no se reconoce por su nombre: la CLI delega en el guardián, o
    apunta su ventana si no corre), X2 (la señal grave exige el mismo origen que el acceso), X3 (el relevo del eco viene
    en el índice firmado), X4 (ninguna ruta de cebo de eco en claro en disco ni en los hallazgos), X5 (rotar sin llave
    nueva se dice y se avisa)."""

    def setUp(self):
        super().setUp()
        self.ops = canaryops
        self.addCleanup(canaryops._reset_for_tests)
        self.plant()
        self.c = self.echo_canaries()[0]

    # ── X1 ──
    def test_x1_windows_count_only_before_the_guardian_started(self):
        ops, t = self.ops, self.now
        ops._add_window(4242, t - 100, t - 90)
        self.assertTrue(ops.own(4242, t - 95))          # sin guardián en este proceso (sus eventos se leen después)
        self.assertFalse(ops.own(4242, t - 80))         # fuera de su ventana
        self.assertFalse(ops.own(4243, t - 95))         # otro pid
        ops._role.update(since=t - 50, pid=os.getpid())   # este proceso es ya el guardián, desde t - 50
        self.assertTrue(ops.own(4242, t - 95))          # lo atrasado, de antes de su arranque: sí
        ops._add_window(4242, t - 10, t + 100)          # una ventana escrita con el guardián en marcha: no esconde nada
        self.assertFalse(ops.own(4242, t))
        self.assertTrue(ops.own(os.getpid(), t))        # el guardián mismo

    def test_x1_the_cli_delegates_to_the_guardian_and_nothing_is_left_in_clear(self):
        ops = self.ops
        stop = ops.serve(canaries.serve_op, _stop_for_tests=True)
        self.addCleanup(stop)
        rc, lines = ops.request("list", {})                               # la CLI (otro proceso) pide; el guardián hace
        self.assertEqual(rc, 0)
        self.assertTrue(any(self.c["path"] in line for line in lines))   # el guardián la abrió para quien la pidió
        raw = open(ops._path()).read()
        self.assertNotIn("credentials.bak", raw)                          # ni la petición ni el resultado, en claro

    def test_x1_without_a_guardian_the_cli_does_it_in_its_own_window(self):
        ops = self.ops
        ops.mark_cli()
        self.assertEqual(canaries._load()["canaries"][-1]["path"], "")   # la CLI fuera de su ventana no abre la llave
        with mock.patch.object(ce, "key_for", side_effect=AssertionError("la CLI abrió la llave")):
            canaries._load()
        rc, lines = ops.run("list", {}, lambda: canaries.run_op("list"))
        self.assertEqual(rc, 0)
        self.assertTrue(any(self.c["path"] in line for line in lines))
        w = [x for x in ops._read().get("windows") or [] if x.get("pid") == os.getpid()]
        self.assertEqual(len(w), 1)
        self.assertLessEqual(w[0]["to"], time.time())                      # cerrada al acabar

    # ── Y1-Y3 (comprobación de ffd96fb) ──
    def test_y1_a_busy_guardian_still_answers_and_the_cli_never_acts_beside_it(self):
        """PoC Y1: con el guardián ocupado en un `plant` largo, un `arx status` (count) se atiende igual (cada petición
        en su hilo); y con el guardián vivo y latiendo, la CLI espera: nunca lo hace ella (su lectura de la llave sería
        un lector nuevo: aviso alto y rotación)."""
        import threading
        ops = self.ops
        slow = threading.Event()

        def execute(op, args):
            if op == "plant":
                slow.wait(8)
            return 0, [op]
        stop = ops.serve(execute, _stop_for_tests=True)
        self.addCleanup(stop)
        self.addCleanup(slow.set)
        t = threading.Thread(target=lambda: ops.request("plant", {}), daemon=True)
        t.start()
        time.sleep(1.0)                                   # el guardián ya está con el «plant»
        t0 = time.time()
        self.assertEqual(ops.request("count", {}), (0, ["count"]))
        self.assertLess(time.time() - t0, 3.0)
        slow.set()
        t.join(10)

    def test_y1_with_a_live_guardian_the_cli_waits_and_never_goes_local(self):
        ops = self.ops
        ops._add_window(os.getppid(), time.time() - 5, None, guard=True)   # un guardián vivo que late, que no atiende
        ops._beat_window(os.getppid(), time.time())
        ops.mark_cli()
        ran = []
        with mock.patch.object(ops, "RESULT_S", 1.0):
            rc, lines = ops.run("count", {}, lambda: ran.append(1) or (0, ["local"]))
        self.assertEqual((rc, ran), (1, []))
        # y si deja de latir (el guardián no corre), la CLI sí lo hace ella, en su ventana
        ops._beat_window(os.getppid(), time.time() - 10 * ops.BEAT_S)
        rc, lines = ops.run("count", {}, lambda: ran.append(1) or (0, ["local"]))
        self.assertEqual((rc, ran), (0, [1]))

    def test_nothing_is_written_once_it_has_stopped(self):
        ops = self.ops
        inside, go = threading.Event(), threading.Event()
        real = ops._beat_window

        def beat(pid, at):
            inside.set()
            go.wait(5)
            real(pid, at)
        with mock.patch.object(ops, "BEAT_S", 0.0), mock.patch.object(ops, "IDLE_S", 0.05), \
                mock.patch.object(ops, "_beat_window", beat):
            stop = ops.serve(lambda op, a: (0, []), _stop_for_tests=True)
            self.assertTrue(inside.wait(5))
            t = threading.Thread(target=stop)
            t.start()
            t.join(0.2)
            self.assertTrue(t.is_alive())       # it waits for the round under way
            go.set()
            t.join(5)
            self.assertFalse(t.is_alive())

    def test_y2_the_guardian_beats_and_its_window_closes_at_its_last_beat(self):
        ops, t = self.ops, time.time()
        ops._add_window(4242, t - 100, None, guard=True)   # el guardián anterior: latió por última vez a t - 60 y murió
        ops._beat_window(4242, t - 60)
        beaten = threading.Event()
        real_beat = ops._beat_window

        def beat(pid, at):
            real_beat(pid, at)
            beaten.set()
        with mock.patch.object(ops, "BEAT_S", 0.2), mock.patch.object(ops, "_beat_window", beat):
            stop = ops.serve(lambda op, a: (0, []), _stop_for_tests=True)
            self.addCleanup(stop)
            w = [x for x in ops._read()["windows"] if x["pid"] == 4242][0]
            self.assertEqual(w["to"], t - 60)
            self.assertTrue(ops.own(4242, t - 70))
            self.assertFalse(ops.own(4242, t - 30))          # su pid, ya muerto, en manos de otro: no es de Arx
            # el latido lo da su hilo: se espera a que lo dé (no un tiempo fijo, que con la máquina cargada no basta)
            self.assertTrue(beaten.wait(30))
            me = [x for x in ops._read()["windows"] if x["pid"] == os.getpid() and x.get("guard")][0]
            self.assertGreater(me["beat"], me["from"])       # el de ahora late

    def test_a_guardian_that_leaves_closes_its_own_window(self):
        ops = self.ops
        self.addCleanup(ops.serve(lambda op, a: (0, []), _stop_for_tests=True))
        st = ops._read()
        for x in st["windows"]:
            x.update({"from": time.time() - 40, "beat": time.time() - 15})   # su último latido, de hace rato
        ops._write(st)
        ops.leave()
        w = [x for x in ops._read()["windows"] if x["pid"] == os.getpid()][0]
        self.assertAlmostEqual(w["to"], time.time() + ops.LEAVE_S, delta=1.5)
        self.assertFalse(ops._guardian_alive())              # la CLI ya no lo espera
        ops._beat_window(os.getpid(), time.time())           # un latido que llegue después no la vuelve a abrir
        self.assertEqual([x["to"] for x in ops._read()["windows"] if x["pid"] == os.getpid()], [w["to"]])
        with mock.patch.object(ops.os, "getpid", return_value=os.getpid() + 1):   # el siguiente
            ops._reset_for_tests()
            self.addCleanup(ops.serve(lambda op, a: (0, []), _stop_for_tests=True))
            old = os.getpid() - 1
            self.assertTrue(ops.own(old, w["to"] - ops.LEAVE_S - 1))      # después de su último latido
            self.assertFalse(ops.own(old, w["to"] + 1))

    def test_a_guardian_killed_at_once_ended_when_its_unit_did(self):
        from arx import sdbus
        from arx.modules import hangguard
        ops, now = self.ops, time.time()
        beat = now - 30
        for said, want in ((beat + 12, beat + 12), (beat - 5, beat), (now + 5, beat), (0, beat), (None, beat)):
            got = None if said is None else {"ActiveExitTimestamp": str(int(said * 1e6))}
            with self.subTest(said=said), mock.patch.object(hangguard, "in_service", return_value=True), \
                    mock.patch.object(sdbus, "show", return_value=got):
                self.assertAlmostEqual(ops._ended(beat, now), want, delta=0.001)
        with mock.patch.object(hangguard, "in_service", return_value=False), \
                mock.patch.object(sdbus, "show", side_effect=AssertionError):
            self.assertEqual(ops._ended(beat, now), beat)

    def test_y3_local_decoys_never_follow_a_link_in_the_home(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        link = os.path.join(self.tmp, "home", "mallory")
        os.symlink(outside, link)
        canaries._plant_local([link])
        self.assertEqual(os.listdir(outside), [])
        self.assertNotIn(link, " ".join(c["path"] for c in canaries._load()["canaries"]))

    # ── X2 ──
    def test_x2_the_canary_is_serious_only_with_the_same_origin_as_an_access(self):
        from arx.modules import intrusion
        canary = {"kind": "canary_echo", "sev": "crit", "target": {"user": "alice", "session_origin": "198.51.100.10",
                                                                    "canary": "ab" * 8}}
        cls, sev = intrusion.signal_of(canary)
        other = [{"cls": cls, "sev": sev, "kind": "canary_echo", "origin": "198.51.100.10"},
                 {"cls": intrusion.ACCESS, "sev": 2, "kind": "login_users", "origin": "203.0.113.77"}]
        self.assertFalse(intrusion.confirmed(other, "user"))                # la PoC: otro origen, solo evidencia
        self.assertFalse(intrusion.confirmed([dict(other[0], origin=None), other[1]], "user"))
        same = [other[0], dict(other[1], origin="198.51.100.10")]
        self.assertTrue(intrusion.confirmed(same, "user"))

    def test_x2_note_keeps_the_origins_of_the_signals(self):
        from arx.modules import intrusion
        canary = {"kind": "canary_echo", "sev": "crit", "fp_key": "canary_echo|x",
                  "target": {"user": "alice", "session_origin": "198.51.100.10", "canary": "ab" * 8}}
        with mock.patch.object(intrusion, "_verified_origins", return_value=["198.51.100.10"]):
            d = intrusion.note([canary, {"kind": "login_users", "sev": "high", "fp_key": "login|x",
                                         "target": {"user": "alice@198.51.100.10"}}],
                               d=intrusion.load())
        sigs = d["actors"]["alice"]["signals"]
        self.assertEqual(sorted(str(s.get("origin")) for s in sigs), ["198.51.100.10", "198.51.100.10"])

    # ── X3 ──
    def test_x3_the_relay_comes_in_the_signed_index(self):
        self.relay = "https://eco.example"
        self.plant([self.home2])
        self.assertTrue(any(p["url"].startswith("https://eco.example/canary/v1/register") for p in self.posts[-2:]))
        self.assertEqual(ce.relay_url(self.cfg), "https://eco.example")
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        self.run_echoes()
        self.assertTrue(any(u.startswith("https://eco.example/vaccines/canary-1.json") for u in self.urls))
        self.assertTrue(all(u.startswith(URL) for u in self.urls if u.endswith("/canary.json")))

    def test_x3_a_relay_out_of_rules_is_ignored(self):
        for bad in ("http://eco.example", "https://x." + ZONE, "https://eco.example/path", "https://u@eco.example",
                    "ftp://eco.example", 7):
            self.relay = bad
            self.serial += 1
            self.publish()
            self.sync()
            self.assertEqual(ce.relay_url(self.cfg), URL, bad)

    # ── X4 ──
    def test_x4_no_echo_bait_path_in_clear_anywhere(self):
        ce.plan([self.home2])                               # pendiente
        ce.rotate()                                         # retirados
        self.publish()
        self.sync()
        self.echo(self.c, ip="203.0.113.9", asn=64500)      # un eco de un retirado
        f = self.run_echoes()
        self.assertTrue(f)
        ce.findings(now=self.now)
        st_raw = open(ce._path()).read() + open(canaries._path()).read()
        for leak in ("credentials.bak", ".env.production", self.home2, ".aws/"):   # el señuelo local de siempre, sí
            self.assertNotIn(leak, st_raw, leak)
        on_disk = [c for c in json.loads(open(canaries._path()).read())["canaries"] if "echo" in c]
        self.assertTrue(on_disk)
        self.assertTrue(all(set(c) == {"echo", "enc"} and set(c["echo"]) == {"pubid", "kid"} for c in on_disk))
        text = json.dumps(f + ce.findings(now=self.now))
        for leak in ("credentials.bak", self.home):
            self.assertNotIn(leak, text, leak)
        self.assertEqual(f[0]["target"]["canary"], self.c["echo"]["pubid"][:16])

    # ── X5 ──
    def test_x5_a_rotation_without_a_new_key_is_said_and_reported(self):
        with mock.patch.object(ce, "_new_key", return_value=None):
            r = ce.rotate(new_key=True, now=self.now)
        self.assertFalse(r["new_key"])
        kinds = [x["fp_key"] for x in ce.findings(now=self.now)]
        self.assertTrue(any(k.startswith("canary_echo_key|rotate_failed") for k in kinds), kinds)
        t = int(self.now)
        ev = [f'type=SYSCALL msg=audit({t}.0:7): arch=c000003e syscall=257 success=yes a2=0 pid=31337 auid=1000 '
              f'uid=0 comm="cp" exe="/usr/bin/cp" key="arx_canarykey"',
              f'type=PATH msg=audit({t}.0:7): item=0 name="{ce._keys_path()}" nametype=NORMAL']
        k0 = ce.current_key()[0]
        with mock.patch.object(ce, "_new_key", return_value=None):
            out = ce.note_key_read([ev], now=self.now + 8 * 86400)
        self.assertEqual(ce.current_key()[0], k0)
        self.assertIn("canary_echo_key", [x["kind"] for x in out])
        read = [x for x in out if x["kind"] == "canary_key_read"][0]
        self.assertTrue(read["target"].get("rotate_failed"))


class Policy(unittest.TestCase):
    def test_nobody_acts_alone_on_an_echo(self):
        from arx.ai import decisions, verdict
        from arx.modules import guard, intrusion, response
        for kind in ("canary_echo", "canary_echo_hijack", "canary_echo_flooded", "canary_key_read"):
            self.assertEqual(response.classify({"kind": kind, "sev": "crit"})["tier"], 0)
            self.assertIn(kind, decisions.NEVER_LEARN)
            self.assertNotIn("block_origin", verdict.allowed_actions(kind))
            self.assertIn(kind, guard.LEARNING_KINDS)
        for kind in ("canary_echo_stale", "canary_echo_key"):
            self.assertIn(kind, guard.LEARNING_KINDS)
            self.assertNotEqual(response.classify({"kind": kind, "sev": "high"})["why"],
                                response.classify({"kind": "no-such-kind", "sev": "high"})["why"])   # no «señal débil»
        # decisión 5: el eco con su cuenta es una clase propia que sola no confirma
        sig = [{"kind": "canary_echo", "cls": "canary", "sev": 3, "origin": "198.51.100.10"}]
        self.assertFalse(intrusion.confirmed(sig, "user"))
        self.assertTrue(intrusion.confirmed(sig + [{"kind": "login_users", "cls": "access", "sev": 3,
                                                    "origin": "198.51.100.10"}], "user"))   # X2: el mismo origen


if __name__ == "__main__":
    unittest.main()
