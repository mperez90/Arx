"""0.1.2 · canarios (idea A): el eco externo desde el host. Registro antes que fichero, plantar sin romper nada del
dueño, el canal firmado (cadena maestra → llave «red» → índice → páginas), antirrepetición, origen y gravedad sin falsos
críticos, un uso = un aviso, la historia con lo visto en local, la toma del registro, rotar y el clon.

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
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import consensus, ed25519, jury, sealbox  # noqa: E402
from arx.modules import canaries, canaryecho as ce  # noqa: E402

ZONE = "example-echo.net"
URL = "https://w.example"


def _key(i: int) -> tuple[bytes, str]:
    s = (i + 7100).to_bytes(4, "big") * 8
    return s, ed25519.public_key(s).hex()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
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
        self.cfg = {"network": {"net": "lab"}, "canaries": {"echo_url": URL}}
        self.master_sec, self.master_pk = _key(1)
        self.net_sec, self.net_pk = _key(2)
        self.now = time.time()
        self.serial = 100
        self.zone = ZONE
        self.files: dict[str, bytes] = {}
        self.registered: dict[str, str] = {}
        self.posts: list[dict] = []
        self.post_fails = False
        self.conflict: set[str] = set()
        self.echoes: list[dict] = []
        for p in (mock.patch.object(ce, "_machine", return_value="m1"),
                  mock.patch("arx.modules.sensors.ensure_audit_rules", return_value=True)):
            p.start()
            self.addCleanup(p.stop)

    # ── un Worker y una autoridad de prueba ──────────────────────────────────
    def post(self, url, body):
        if self.post_fails:
            raise OSError("no route")
        self.posts.append({"url": url, "body": body})
        items = []
        for it in body["items"]:
            if it["tid"] in self.conflict:
                items.append({"tid": it["tid"], "status": "conflict"})
                continue
            have = self.registered.setdefault(it["tid"], it["box"])
            items.append({"tid": it["tid"], "status": "ok" if have == it["box"] else "conflict"})
        return 200, {"ok": True, "items": items, "you": "198.51.100.7"}

    def fetch(self, url):
        name = url.rsplit("/", 1)[-1]
        if name not in self.files:
            raise OSError("404")
        return self.files[name]

    def delegation(self, net="lab", key=None):
        nb = datetime.fromtimestamp(self.now, timezone.utc) - timedelta(days=1)
        return consensus.seal({"kind": "network-delegation", "network_key": key or self.net_pk, "serial": 1,
                               "net": net, "not_before": nb.isoformat(), "not_after": (nb + timedelta(days=20)).isoformat()},
                              self.master_sec)

    def publish(self, net="lab", serial=None, issued=None, signer=None, zone="__default__", buckets=1):
        serial = self.serial if serial is None else serial
        pages = []
        for b in range(buckets):
            ents = sorted((e for e in self.echoes if jury.bucket(e["tid"], buckets) == b), key=lambda e: e["hid"])
            pages.append(jury.canonical({"ctx": "arx-canary-page-v1", "net": net, "serial": serial, "bucket": b,
                                         "buckets": buckets, "echoes": ents}))
        idx = {"ctx": "arx-canary-feed-v1", "kind": "canary-feed", "net": net, "serial": serial,
               "issued": datetime.fromtimestamp(issued or self.now, timezone.utc).isoformat(), "buckets": buckets,
               "pages": [hashlib.sha256(p).hexdigest() for p in pages]}
        if zone:
            idx["zone"] = self.zone if zone == "__default__" else zone
        self.files = {"canary.json": json.dumps({"delegation": self.delegation(net),
                                                  "canary": consensus.seal(idx, signer or self.net_sec)}).encode()}
        for b, p in enumerate(pages):
            self.files[f"canary-{b + 1}.json"] = p

    def echo(self, c, at=None, via="http", hid=None, **fields):
        """Un eco como lo sella el Worker para la caja de ese canario."""
        k = ce.key()
        tid = c["echo"]["tid"]
        hid = hid or os.urandom(16).hex()
        plain = {"ctx": "arx-canary-echo-v1", "v": 1, "net": "lab", "tid": tid, "hid": hid,
                 "at": int(at or self.now - 60), "via": via, "client": "aws", **fields}
        blob = sealbox.seal_to(bytes.fromhex(ce.box_public(k, c["token"])), consensus.canonical(plain),
                               ce.echo_aad("lab", tid, hid))
        e = {"tid": tid, "hid": hid, "at": plain["at"], "sealed": base64.b64encode(blob).decode()}
        self.echoes.append(e)
        return e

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


class Planting(Base):
    def test_file_only_after_registration(self):
        self.post_fails = True
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.publish()
        r = self.sync()
        self.assertEqual(r["planted"], 0)
        self.assertEqual(self.echo_canaries(), [])
        pend = ce.load()["pending"]
        self.assertEqual(len(pend), 1)
        self.assertFalse(os.path.lexists(pend[0]["path"]))   # sin registro, el token no existe en ningún fichero
        self.post_fails = False
        r = self.sync()
        self.assertEqual(r["planted"], 1)
        c = self.echo_canaries()[0]
        with open(c["path"]) as f:
            text = f.read()
        self.assertIn(f"{c['token']}.{ZONE}", text)
        self.assertEqual(ce.load()["pending"], [])
        # lo que salió del host: tid y caja, y nada más (ni el token, ni la llave del nodo, ni rutas)
        sent = json.dumps([p["body"] for p in self.posts])
        for leak in (c["token"], self.home, "alice", ce.key().hex()):
            self.assertNotIn(leak, sent)
        self.assertEqual(set(self.posts[-1]["body"]["items"][0]), {"tid", "box"})

    def test_no_zone_no_registration(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.publish(zone=None)
        self.sync()
        self.assertEqual(self.posts, [])
        self.assertEqual(len(ce.load()["pending"]), 1)
        self.cfg["canaries"]["echo_zone"] = "lab-echo.example"   # un laboratorio la fija en la configuración
        self.sync()
        self.assertIn("lab-echo.example", open(self.echo_canaries()[0]["path"]).read())

    def test_conflict_on_a_new_token_drops_it(self):
        with mock.patch("arx.modules.canaries.config.load_config", return_value=self.cfg):
            canaries.plant([self.home])
        self.conflict.add(ce.load()["pending"][0]["tid"])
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
            self.assertEqual(st.st_uid, os.stat(os.path.dirname(c["path"])).st_uid)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.home, ".aws")).st_mode), 0o700)
        self.assertTrue(cs[0]["path"].endswith("/.aws/credentials.bak"))

    def test_never_touches_what_exists_nor_follows_links(self):
        outside = os.path.join(self.tmp, "outside")
        os.makedirs(outside)
        os.symlink(outside, os.path.join(self.home, ".aws"))     # el usuario apunta ~/.aws a otro sitio
        self.assertIsNone(ce.write_decoy(self.home, "s3", "x"))
        self.assertEqual(os.listdir(outside), [])
        with open(os.path.join(self.home2, ".env.production"), "w") as f:
            f.write("REAL=1\n")
        self.assertIsNone(ce.write_decoy(self.home2, "env", "x"))
        self.assertEqual(open(os.path.join(self.home2, ".env.production")).read(), "REAL=1\n")
        os.symlink("/etc/passwd", os.path.join(self.home2, ".npmrc.bak"))
        self.assertIsNone(ce.write_decoy(self.home2, "npm", "x"))
        # y el plan se salta el sitio con algo ya en esa ruta
        os.makedirs(os.path.join(self.home2, ".aws"))
        open(os.path.join(self.home2, ".aws", "credentials.bak"), "w").close()
        self.assertEqual(ce.plan([self.home2]), [])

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
        self.serial += 1
        self.publish()
        r = self.sync()
        self.assertEqual(r["echoes"], 1)
        f = [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "crit")
        self.assertIn("AS14061", f[0]["detail"])
        self.assertEqual(f[0]["target"]["from_ip"], "203.0.113.9")
        self.assertNotIn("ip", f[0]["target"])   # nada automático bloquea ni comparte por un eco
        self.assertIn("no se vio", f[0]["why"])  # sin lectura local: Arx pudo estar cegado

    def test_chain_must_hold(self):
        self.echo(self.c, ip="203.0.113.9")
        cases = {"otra llave firma el índice": dict(signer=_key(9)[0]), "otra red": dict(net="prod"),
                 "del futuro": dict(issued=self.now + 3600)}
        for why, kw in cases.items():
            self.serial += 1
            self.publish(**kw)
            r = self.sync()
            self.assertFalse(r["ok"], why)
            self.assertEqual(r["echoes"], 0, why)
        self.publish(serial=1)   # un índice más viejo que el último visto: repetición
        r = self.sync()
        self.assertFalse(r["ok"])
        # una página que no casa con su índice: nada a medias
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
        self.publish()
        self.assertEqual(self.sync()["echoes"], 0)              # el mismo hid otra vez: nada
        self.echo(self.c, at=self.now - 9 * 86400)               # fuera de la ventana de 8 días
        moved = dict(e, hid=os.urandom(16).hex())                # un sobre copiado a otra entrada no abre (AAD)
        self.echoes.append(moved)
        self.serial += 1
        self.publish()
        self.assertEqual(self.sync()["echoes"], 0)
        self.assertGreaterEqual(ce.load().get("rejected", 0), 1)

    def test_only_my_buckets_are_fetched(self):
        self.serial += 1
        self.echo(self.c, ip="203.0.113.9")
        self.publish(buckets=4)
        got = []
        orig = self.fetch
        self.fetch = lambda url: (got.append(url), orig(url))[1]
        self.assertEqual(self.sync()["echoes"], 1)
        pages = [u for u in got if "canary-" in u]
        self.assertEqual(pages, [f"{URL}/vaccines/canary-{jury.bucket(self.c['echo']['tid'], 4) + 1}.json"])


class Severity(Base):
    def setUp(self):
        super().setUp()
        self.plant([self.home])
        self.c = self.echo_canaries()[0]

    def run_echoes(self):
        self.serial += 1
        self.publish()
        self.sync()
        return [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo"]

    def test_own_host_is_never_critical(self):
        self.echo(self.c, ip="198.51.100.7", client="aws")   # la IP de salida que devolvió el registro
        f = self.run_echoes()
        self.assertEqual(f[0]["sev"], "med")
        self.assertEqual(f[0]["target"]["origin"], "self")

    def test_own_host_after_a_local_read_is_low(self):
        cs = canaries._load()
        cs["canaries"][-1]["local"] = [{"what": "read", "at": int(self.now - 600)}]
        canaries._save(cs)
        self.echo(self.c, ip="198.51.100.7")
        self.assertEqual(self.run_echoes()[0]["sev"], "low")

    def test_scanner_is_high_not_critical(self):
        self.echo(self.c, ip="203.0.113.50", client="scanner", ua="TruffleHog")
        self.echo(self.c, ip="203.0.113.51", client="http", ua="trufflehog/3.88", asn=1)   # aunque el Worker no lo vea
        f = self.run_echoes()
        self.assertEqual({x["sev"] for x in f}, {"high"})
        self.assertTrue(all(x["target"]["origin"] == "scanner" for x in f))

    def test_dns_is_high_and_folds_into_http(self):
        self.echo(self.c, via="dns", client="dns", qtype="A", colo="FRA", at=self.now - 3600)
        f = self.run_echoes()
        self.assertEqual([x["sev"] for x in f], ["high"])
        self.echo(self.c, via="dns", client="dns", at=self.now - 100)
        self.echo(self.c, ip="203.0.113.9", asn=64500, at=self.now - 30)   # el mismo uso visto por HTTP
        f = self.run_echoes()
        self.assertEqual(sorted(x["target"]["origin"] for x in f), ["dns", "outside"])
        dns = [x for x in f if x["target"]["origin"] == "dns"][0]
        self.assertEqual(dns["target"]["uses"], 1)   # el de hace 100 s se absorbe en el HTTP

    def test_one_use_one_alert(self):
        for i in range(12):
            self.echo(self.c, ip=f"203.0.113.{i + 1}", asn=64500, at=self.now - 600 + i)
        self.echo(self.c, ip="192.0.2.1", asn=64999)
        f = self.run_echoes()
        self.assertEqual(len(f), 2)                              # dos redes, dos avisos
        self.assertEqual(max(x["target"]["uses"] for x in f), 12)
        fps = {x["fp_key"] for x in f}
        self.serial += 1                                         # la siguiente vuelta: las mismas huellas
        self.publish()
        self.sync()
        self.assertEqual({x["fp_key"] for x in ce.findings(now=self.now) if x["kind"] == "canary_echo"}, fps)

    def test_story_cites_the_local_read(self):
        os.utime(self.c["path"], ns=(time.time_ns() + 5_000_000_000, os.stat(self.c["path"]).st_mtime_ns))
        local = [x for x in canaries.check() if x["kind"] == "canary"]
        self.assertTrue(local)   # la lectura local se avisa como siempre…
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        f = self.run_echoes()[0]
        self.assertIn("visto aquí antes", f["why"])            # …y la historia del eco la cita
        self.assertEqual(f["sev"], "crit")

    def test_auditd_names_who_read_it(self):
        """La lectura que vio auditd (regla arx_canary) entra en la historia con la cuenta de la sesión y el programa;
        la misma lectura vista también por el atime no se repite."""
        import pwd
        me = pwd.getpwuid(os.getuid()).pw_name
        rel = os.path.relpath(self.c["path"], self.home)
        t = int(self.now) - 300
        a = f"msg=audit({t}.123:9001)"
        ev = [f'type=SYSCALL {a}: arch=c000003e syscall=257 success=yes exit=3 auid={os.getuid()} uid=0 '
              f'comm="cat" exe="/usr/bin/cat" key="arx_canary"', f'type=CWD {a}: cwd="{self.home}"',
              f'type=PATH {a}: item=0 name="{rel}" inode=1 dev=08:01 mode=0100600 nametype=NORMAL']
        canaries.note_audit([ev])
        canaries.note_audit([ev])                                 # el mismo evento otra vez: nada nuevo
        rec = self.echo_canaries()[0]
        self.assertEqual(rec["local"], [{"what": "read", "at": t, "by": f"{me} (/usr/bin/cat)"}])
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        f = self.run_echoes()[0]
        self.assertIn(f"por {me} (/usr/bin/cat)", f["why"])

    def test_findings_fade_after_three_days(self):
        self.echo(self.c, ip="203.0.113.9", at=self.now - 3600)
        self.run_echoes()
        self.assertEqual([x for x in ce.findings(now=self.now + 4 * 86400) if x["kind"] == "canary_echo"], [])

    def test_live_connection_is_told_never_blocked(self):
        conns = [{"state": "ESTABLISHED", "remote_ip": "203.0.113.9", "local_port": 22, "exe": "/usr/sbin/sshd"}]
        self.echo(self.c, ip="203.0.113.9", asn=64500)
        with mock.patch("arx.modules.recon.connection_owners", return_value=conns):
            f = self.run_echoes()[0]
        self.assertIn("arx block 203.0.113.9", f["why"])
        from arx.modules import response
        self.assertEqual(response.classify(f)["tier"], 0)        # nada se bloquea solo


class Lifecycle(Base):
    def test_hijack_after_lapse_is_reported(self):
        self.plant([self.home])
        c = self.echo_canaries()[0]
        self.conflict.add(c["echo"]["tid"])
        self.sync(now=self.now + ce.RENEW_EVERY_S + 1)
        f = [x for x in ce.findings(now=self.now + ce.RENEW_EVERY_S + 2) if x["kind"] == "canary_echo_hijack"]
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "high")

    def test_renewal_weekly_not_every_sync(self):
        self.plant([self.home])
        n = len(self.posts)
        self.sync(now=self.now + 3600)
        self.assertEqual(len(self.posts), n)
        self.sync(now=self.now + ce.RENEW_EVERY_S + 10)
        self.assertEqual(len(self.posts), n + 1)

    def test_rotate_retires_and_keeps_listening(self):
        self.plant([self.home])
        old = self.echo_canaries()[0]
        r = ce.rotate(now=self.now)
        self.assertEqual(r["rotated"], 1)
        self.assertFalse(os.path.exists(old["path"]))
        self.publish()
        self.sync()
        new = self.echo_canaries()[0]
        self.assertNotEqual(new["token"], old["token"])
        self.assertEqual(ce.load()["epoch"], 1)
        # lo robado antes de rotar sigue avisando
        self.echo(old, ip="203.0.113.9", asn=64500)
        self.serial += 1
        self.publish()
        self.assertEqual(self.sync()["echoes"], 1)
        f = [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo"][0]
        self.assertIn("rotado", f["why"])

    def test_rotate_never_deletes_a_changed_bait(self):
        self.plant([self.home])
        c = self.echo_canaries()[0]
        with open(c["path"], "a") as f:
            f.write("# mine\n")
        self.assertEqual(ce.rotate(now=self.now)["kept"], 1)
        self.assertTrue(os.path.exists(c["path"]))

    def test_rotate_new_key_drops_the_old(self):
        self.plant([self.home])
        k0 = ce.key()
        ce.rotate(new_key=True, now=self.now)
        self.assertNotEqual(ce.key(), k0)
        self.assertEqual(ce.load().get("retired"), None)

    def test_a_clone_starts_over(self):
        self.plant([self.home])
        old = self.echo_canaries()[0]
        k0 = ce.key()
        with mock.patch.object(ce, "_machine", return_value="m2"):
            self.publish()
            self.sync()
            self.publish()
            self.sync()
        self.assertNotEqual(ce.key(), k0)
        new = self.echo_canaries()
        self.assertEqual(len(new), 1)
        self.assertNotEqual(new[0]["token"], old["token"])

    def test_the_key_is_one_even_when_created_at_once(self):
        import threading
        got, barrier = [], threading.Barrier(8)

        def make():
            barrier.wait()
            got.append(ce.key())
        threads = [threading.Thread(target=make) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(set(got)), 1)            # con replace, la última pisaba a las demás
        self.assertEqual(ce.key(), got[0])
        self.assertEqual([n for n in os.listdir(os.environ["ARX_STATE_DIR"]) if n.startswith(".canary.key")], [])

    def test_an_echo_keeps_its_path_after_a_new_key(self):
        self.plant([self.home])
        c = self.echo_canaries()[0]
        self.echo(c, ip="203.0.113.9", asn=64500)
        self.serial += 1
        self.publish()
        self.sync()
        ce.rotate(new_key=True, now=self.now)
        f = [x for x in ce.findings(now=self.now) if x["kind"] == "canary_echo"]
        self.assertEqual(f[0]["target"]["path"], c["path"])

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
        self.assertFalse(os.path.exists(ce._key_path()))


class Policy(unittest.TestCase):
    def test_nobody_acts_alone_on_an_echo(self):
        from arx.ai import decisions, verdict
        from arx.modules import guard, response
        for kind in ("canary_echo", "canary_echo_hijack"):
            self.assertEqual(response.classify({"kind": kind, "sev": "crit"})["tier"], 0)
            self.assertIn(kind, decisions.NEVER_LEARN)                 # nunca se aprende como «normal»
            self.assertNotIn("block_origin", verdict.allowed_actions(kind))   # la IA tampoco bloquea por él
            self.assertIn(kind, guard.LEARNING_KINDS)                  # avisa también mientras Arx aprende


if __name__ == "__main__":
    unittest.main()
