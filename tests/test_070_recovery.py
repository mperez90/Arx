"""B3: lo que un cifrador alcanzó a reescribir, de vuelta. Versiones horarias por raíz de datos (instantáneas de btrfs,
ZFS o LVM thin; si no, copias protegidas incrementales), la lista de lo que tocó ESE cifrador y `arx recover` (o el
botón) que devuelve cada fichero desde la última versión de antes, con su nombre de antes, y guarda lo cifrado como
evidencia."""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import actions, ransomware, recovery  # noqa: E402

MOUNTS = """22 1 8:1 / / rw - ext4 /dev/sda1 rw
30 22 0:40 / /srv rw - btrfs /dev/sdb rw
31 22 0:41 / /tank rw - zfs tank/data rw
32 22 253:3 / /data rw - xfs /dev/mapper/vg-data rw
"""


class Backends(unittest.TestCase):
    def test_each_filesystem_gets_its_cheapest_version(self):
        table = recovery.mounts(MOUNTS)
        tools = lambda name: f"/usr/sbin/{name}"   # noqa: E731
        with mock.patch.object(recovery, "_btrfs_subvolume", lambda p, m: "/srv"):
            self.assertEqual(recovery.backend_for("/srv/share", {}, table, tools)["kind"], "btrfs")
        self.assertEqual(recovery.backend_for("/tank/docs", {}, table, tools)["dataset"], "tank/data")
        with mock.patch.object(recovery, "_run", lambda argv, timeout=0: (0, "  Vwi-aotz--|vg|data|pool0\n")), \
                mock.patch.object(recovery, "_is_lvm", lambda source: source == "/dev/mapper/vg-data"):
            b = recovery.backend_for("/data/x", {}, table, tools)
        self.assertEqual((b["kind"], b["vg"], b["lv"], b["pool"]), ("lvm-thin", "vg", "data", "pool0"))
        self.assertEqual(recovery.backend_for("/home", {}, table, lambda n: None)["kind"], "copies")
        self.assertIsNone(recovery.backend_for("/home", {"recovery": {"copies": False}}, table, lambda n: None)["kind"])

    def test_lvs_only_for_real_lvm_volumes(self):
        """Perfil de campo (9-dic): `lvs` por raíz cada 5 min en discos normales era el mayor gasto en reposo."""
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "dm-3", "dm"))
        with open(os.path.join(d, "dm-3", "dm", "uuid"), "w") as f:
            f.write("LVM-abcdef\n")
        os.makedirs(os.path.join(d, "dm-4", "dm"))
        with open(os.path.join(d, "dm-4", "dm", "uuid"), "w") as f:
            f.write("CRYPT-LUKS2-xyz\n")
        link = os.path.join(d, "vg-data")
        os.symlink(os.path.join(d, "dm-3"), link)
        self.assertTrue(recovery._is_lvm(link, sys_block=d))
        self.assertFalse(recovery._is_lvm(os.path.join(d, "dm-4"), sys_block=d))   # LUKS, no LVM
        self.assertFalse(recovery._is_lvm("/dev/sda1", sys_block=d))
        calls = []
        table = recovery.mounts(MOUNTS)
        with mock.patch.object(recovery, "_run", lambda argv, timeout=0: calls.append(argv) or (1, "")):
            recovery.backend_for("/", {}, table, lambda n: f"/usr/sbin/{n}")
        self.assertEqual(calls, [])

    def test_the_cycle_reuses_the_detection_of_the_same_mount(self):
        recovery._backends.clear()
        n, table = [], recovery.mounts(MOUNTS)
        with mock.patch.object(recovery, "mounts", lambda text=None: table), \
                mock.patch.object(recovery, "backend_for", lambda root, cfg=None, table=None: n.append(root) or {"kind": None}):
            recovery._backend_cached("/srv", {}, 1000.0)
            recovery._backend_cached("/srv", {}, 1000.0 + 3600)
            self.assertEqual(n, ["/srv"])
            recovery._backend_cached("/srv", {}, 1000.0 + recovery.BACKEND_TTL_S + 1)
            self.assertEqual(n, ["/srv", "/srv"])

    def test_retention_24_hourly_and_one_a_day_for_a_week(self):
        now = 1_800_000_000.0
        names = [(f"arx-{i}", now - i * 3600) for i in range(24 * 10)]
        kept = recovery.keep(names, now)
        self.assertTrue({f"arx-{i}" for i in range(24)} <= kept)
        self.assertLessEqual(len(kept - {f"arx-{i}" for i in range(24)}), 8)
        self.assertNotIn("arx-239", kept)                                   # más de una semana: fuera


class _CycleBase(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "state"),
                                         "ARX_CONFIG_DIR": os.path.join(self.d, "cfg")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "state"))
        os.makedirs(os.path.join(self.d, "cfg"))
        self.root = os.path.realpath(os.path.join(self.d, "share"))
        self.files = {}
        for sub in ("a", "b", "c"):
            os.makedirs(os.path.join(self.root, sub))
            for i in range(3):
                p = os.path.join(self.root, sub, f"doc{i}.txt")
                with open(p, "w") as f:
                    f.write(f"contenido {sub}{i}\n" * 20)
                os.chmod(p, 0o640)
                self.files[p] = open(p).read()
        self.backend = {"root": self.root, "kind": "copies", "mount": self.root}
        for target, name, value in ((recovery, "backend_for", lambda root, cfg=None, table=None, which=None:
                                     dict(self.backend)),
                                    (recovery, "_root_dir", lambda p: os.path.isdir(p) and not os.path.islink(p)),
                                    (ransomware, "data_roots", lambda cfg=None: [self.root])):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(ransomware._touched.clear)
        self.addCleanup(ransomware._touched_by.clear)

    def encrypt(self):
        """Lo que hace un cifrador: reescribe y renombra con su extensión; uno, cifrado en su sitio."""
        out = []
        for i, p in enumerate(sorted(self.files)):
            data = os.urandom(600)
            if i % 2:
                os.unlink(p)
                p = p + ".locked"
            with open(p, "wb") as f:
                f.write(data)
            out.append(p)
        return out


class Cycle(_CycleBase):
    def test_what_comes_from_a_version_says_its_time(self):
        t0 = time.time() - 600
        recovery.tick([self.root], {}, now=t0)
        old, new = sorted(self.files)[0], os.path.join(self.root, "a", "despues.txt")
        for p in (old, new):
            with open(p, "wb") as f:
                f.write(os.urandom(100))
        ref = ransomware.start_touched({"rush:1"}, time.time() - 5, [old, new])
        still = recovery.recover("abcd1234ef", {"touched": ref, "since": time.time() - 5})
        self.assertFalse(still["ok"])                                   # la lista acaba de crecer: quien los cambia sigue
        self.assertIn("todavía", recovery.summary_text(still))
        ransomware._touched[ref]["grew"] -= recovery.GROWING_S + 1
        res = recovery.recover("abcd1234ef", {"touched": ref, "since": time.time() - 5})
        self.assertEqual((res["hourly"], res["no_version"]), ([{"path": old, "at": recovery.versions(self.root)[0]["at"]}], [new]))
        self.assertEqual(open(old).read(), self.files[old])
        at = time.strftime("%Y-%m-%d %H:%M", time.gmtime(res["hourly"][0]["at"]))
        self.assertEqual((res["hourly_n"], res["bare"]), (1, 0))
        self.assertIn(f"1 de ellos como estaban a las {at} UTC", recovery.summary_text(res))
        self.assertIn("4 más se fueron sin copia", recovery.summary_text({**res, "bare": 4}))

    def test_a_version_then_an_encryptor_then_everything_back(self):
        t0 = time.time() - 600
        self.assertEqual(recovery.tick([self.root], {}, now=t0), [])
        v = recovery.versions(self.root)
        self.assertEqual(len(v), 1)
        store = os.path.join(self.d, "state", "recovery")
        self.assertEqual(os.stat(store).st_mode & 0o777, 0o700)
        touched = self.encrypt()
        new = os.path.join(self.root, "a", "nuevo-despues.txt")       # escrito después de la versión: no vuelve
        with open(new, "wb") as f:
            f.write(os.urandom(100))
        ref = ransomware.start_touched({"pid:42"}, time.time() - 5, touched + [new])
        ransomware._touched[ref]["grew"] -= recovery.GROWING_S + 1
        res = recovery.recover("abcd1234ef", {"touched": ref, "ext": ".locked", "pid": None})
        self.assertTrue(res["ok"])
        self.assertEqual((res["restored"], res["missing"]), (9, 1))
        for p, content in self.files.items():
            self.assertEqual(open(p).read(), content, p)
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o640)
            self.assertFalse(os.path.exists(p + ".locked"))
        evidence = os.path.join(self.root, recovery.EVIDENCE_DIR, "abcd1234ef")
        self.assertEqual(res["evidence"], [evidence])
        kept = [os.path.join(dp, f) for dp, _d, fs in os.walk(evidence) for f in fs]
        self.assertEqual(len(kept), 9)                                  # lo cifrado, guardado, no borrado
        self.assertIn("volvieron 9 fichero(s)", recovery.summary_text(res))

    def test_the_second_version_links_what_did_not_change(self):
        t0 = time.time() - 7200
        recovery.tick([self.root], {}, now=t0)
        p = sorted(self.files)[0]
        with open(p, "a") as f:
            f.write("cambio\n")
        recovery.tick([self.root], {}, now=t0 + 3700)
        base = os.path.join(self.d, "state", "recovery", recovery._rootkey(self.root))
        v1, v2 = sorted(n for n in os.listdir(base) if n.startswith("arx-"))
        q = sorted(self.files)[1]
        rel = os.path.relpath(q, self.root)
        self.assertEqual(os.stat(os.path.join(base, v1, "data", rel)).st_ino,
                         os.stat(os.path.join(base, v2, "data", rel)).st_ino)   # el mismo inodo: sin copiar
        relp = os.path.relpath(p, self.root)
        self.assertNotEqual(os.stat(os.path.join(base, v1, "data", relp)).st_ino,
                            os.stat(os.path.join(base, v2, "data", relp)).st_ino)

    def test_a_version_that_is_gone_is_forgotten_and_a_new_one_taken_at_once(self):
        """Lab B3: el sistema de ficheros se rehízo y el estado seguía diciendo «hay una versión de hace
        un rato»: no se hacía otra y recuperar buscaba versiones que ya no existían."""
        t0 = time.time() - 600
        recovery.tick([self.root], {}, now=t0)
        name = recovery.versions(self.root)[0]["name"]
        shutil.rmtree(os.path.join(self.d, "state", "recovery", recovery._rootkey(self.root), name))
        recovery.tick([self.root], {}, now=t0 + 60)                     # menos de una hora después
        vs = recovery.versions(self.root)
        self.assertEqual(len(vs), 1)
        self.assertNotEqual(vs[0]["name"], name)
        with mock.patch.object(recovery, "fs_id", lambda b: "otro"):    # otro sistema de ficheros: de cero
            recovery.tick([self.root], {}, now=t0 + 120)
            self.assertEqual(len(recovery.versions(self.root)), 1)

    def test_a_listing_that_fails_forgets_nothing(self):
        """Revisión de código: un `lvs` que tardaba vaciaba la lista y esas instantáneas no se podaban nunca."""
        t0 = time.time() - 600
        recovery.tick([self.root], {}, now=t0)
        before = recovery.versions(self.root)
        with mock.patch.object(recovery, "existing", lambda b: None):
            recovery.tick([self.root], {}, now=t0 + 60)
        self.assertEqual(recovery.versions(self.root), before)

    def test_a_failing_version_is_retried_hourly_not_every_cycle(self):
        """Revisión de código: sin ninguna versión (no cabe), se recorría la raíz entera cada 5 min."""
        calls = []
        real = recovery.take
        with mock.patch.object(recovery, "take", lambda *a, **k: calls.append(1) or real(*a, **k)):
            t = time.time()
            recovery.tick([self.root], {"recovery": {"copies_max_gb": 0}}, now=t)
            recovery.tick([self.root], {"recovery": {"copies_max_gb": 0}}, now=t + 300)
            self.assertEqual(len(calls), 1)
            recovery.tick([self.root], {"recovery": {"copies_max_gb": 0}}, now=t + recovery.EVERY_S + 1)
            self.assertEqual(len(calls), 2)

    def test_btrfs_evidence_stays_in_the_files_subvolume(self):
        self.assertEqual(recovery.evidence_base({"kind": "btrfs", "subvol": "/srv/data", "mount": "/"}), "/srv/data")
        self.assertEqual(recovery.evidence_base({"kind": "zfs", "mount": "/tank"}), "/tank")
        self.assertEqual(recovery.evidence_base({"kind": "copies"}), "/")

    def test_over_budget_nothing_is_copied_and_it_says_so(self):
        out = recovery.tick([self.root], {"recovery": {"copies_max_gb": 0}}, now=time.time())
        self.assertEqual([f["kind"] for f in out], ["recovery"])
        self.assertIn("presupuesto", out[0]["detail"])

    def test_not_while_the_encryptor_runs_and_not_without_a_list(self):
        with mock.patch.object(recovery, "_alive", lambda t: True):
            self.assertIn("sigue en marcha", recovery.recover("x", {"touched": "r", "pid": 1})["why"])
        self.assertFalse(recovery.recover("x", {})["ok"])


class CycleLinks(_CycleBase):
    def test_a_link_inside_a_snapshot_never_leads_out_of_it(self):
        """Revisión de seguridad: un directorio del usuario cambiado por un enlace antes de la instantánea llevaba la
        restauración al sistema vivo (p. ej. a un fichero de otra cuenta)."""
        sub = os.path.join(self.d, "vol")
        snap = os.path.join(sub, recovery.SNAP_DIR, "arx-1")
        os.makedirs(os.path.join(snap, "ana"))
        with open(os.path.join(snap, "ana", "doc.txt"), "w") as f:
            f.write("mío")
        secret = os.path.join(self.d, "otra-cuenta")
        os.makedirs(secret)
        with open(os.path.join(secret, "nomina.pdf"), "w") as f:
            f.write("ajeno")
        os.symlink(secret, os.path.join(snap, "malo"))
        b = {"kind": "btrfs", "root": sub, "subvol": sub, "mount": sub}
        v = recovery._View(b, "arx-1")
        self.assertEqual(v.source(os.path.join(sub, "ana", "doc.txt"))[0],
                         os.path.realpath(os.path.join(snap, "ana", "doc.txt")))
        self.assertIsNone(v.source(os.path.join(sub, "malo", "nomina.pdf")))

    def test_a_restore_never_brings_setuid_back(self):
        src = os.path.join(self.d, "suid")
        with open(src, "w") as f:
            f.write("x")
        os.chmod(src, 0o4755)
        dest = os.path.join(self.root, "a", "vuelto")
        self.assertTrue(recovery._restore_one(src, {"mode": 0o4755, "uid": os.getuid(), "gid": os.getgid()}, dest))
        self.assertEqual(os.stat(dest).st_mode & 0o7777, 0o755)

    def test_a_planted_link_as_evidence_dir_is_refused(self):
        with mock.patch.object(recovery, "_root_dir", recovery._root_dir.__wrapped__
                               if hasattr(recovery._root_dir, "__wrapped__") else lambda p: not os.path.islink(p)
                               and os.path.isdir(p)):
            os.symlink(self.d, os.path.join(self.root, recovery.EVIDENCE_DIR))
            self.assertIsNone(recovery.evidence_dir(self.root, "abcd"))


class Touched(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d})
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(ransomware._touched.clear)
        self.addCleanup(ransomware._touched_by.clear)

    def test_the_list_follows_the_encryptor_until_it_is_stopped(self):
        ref = ransomware.start_touched({"pid:7", "cg:x"}, 1000.0, ["/srv/a", "/srv/b"])
        ransomware.note_touched("pid:7", "/srv/c")
        ransomware.note_touched("cg:x", "/srv/d")
        ransomware.note_touched("pid:8", "/srv/z")                      # otro proceso: no es suyo
        ransomware.flush_touched()
        ransomware._touched.clear()
        self.assertEqual(ransomware.touched(ref), {"since": 1000.0, "paths": ["/srv/a", "/srv/b", "/srv/c", "/srv/d"],
                                                   "at": mock.ANY, "grew": mock.ANY})

    def test_the_finding_carries_it_and_offers_the_button(self):
        f = ransomware.finding_of({"pid": 7, "exe": "/tmp/x"}, ["/srv/a/1"] * 3, {"encrypted": 3, "sampled": 3},
                                  touched_ref="r1", since=5.0)
        self.assertEqual((f["target"]["touched"], f["target"]["since"]), ("r1", 5.0))
        offers = actions.offers(f, {"fp": "abcd1234"})
        self.assertEqual(offers[0]["action"], "recover")
        self.assertTrue(actions.needs_code(offers[0]))                  # sobrescribe ficheros: con tu código

    def test_the_incident_is_found_by_its_id(self):
        from arx.modules import response
        with open(response._incidents_path(), "w") as f:
            f.write(json.dumps({"fp": "abcd1234ff", "finding_kind": "ransomware", "target": {"touched": "r9"}}) + "\n")
            f.write(json.dumps({"fp": "abcd9999", "finding_kind": "port_scan"}) + "\n")
            f.write(json.dumps({"fp": "beef1234", "finding_kind": "data_destruction", "target": {"touched": "r8"}}) + "\n")
            f.write(json.dumps({"fp": "beef9999", "finding_kind": "data_destruction", "target": {"path": "/srv/x"}}) + "\n")
        self.assertEqual(recovery.find_incident("abcd12"), ("abcd1234ff", {"touched": "r9"}))
        self.assertEqual(recovery.find_incident("beef1"), ("beef1234", {"touched": "r8"}))
        self.assertIsNone(recovery.find_incident("beef9"))            # sin lista no hay nada que devolver
        self.assertIsNone(recovery.find_incident("abcd99"))
        self.assertIsNone(recovery.find_incident("../etc"))


if __name__ == "__main__":
    unittest.main()
