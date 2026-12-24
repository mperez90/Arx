"""0.1.2 · egreso (B32): el perfil de los servicios que no cuelgan directamente de system.slice: las instancias de una
plantilla (PostgreSQL en Debian: system.slice/system-postgresql.slice/postgresql@15-main.service) y los de un slice propio."""
import os
import re
import shutil
import sys
import tempfile
import unittest
from datetime import timedelta
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import beacon, cutchain, dnswatch, execwatch, exfil, nftnl, profile  # noqa: E402
from test_nft_budget import NOW, STEP, _Sweeps  # noqa: E402

PG15 = "system.slice/system-postgresql.slice/postgresql@15-main.service"
PG16 = "system.slice/system-postgresql.slice/postgresql@16-main.service"
APP = "web.slice/web-app.slice/tienda.service"
WEB = "system.slice/nginx.service"


class WhichServices(unittest.TestCase):
    def tree(self, *paths):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root, True)
        for p in paths:
            os.makedirs(os.path.join(root, p))
        return mock.patch.object(profile, "CGROUP_ROOT", root)

    def test_by_the_real_path_of_their_cgroup(self):
        with self.tree(WEB, PG15 + "/sub", APP, "a.slice/a-b.slice/a-b-c.slice/hondo.service",
                       "user.slice/user-1000.slice/user@1000.service/app.slice/x.service", "machine.slice/caja.service",
                       "kubepods.slice/kubepods-besteffort.slice/y.service", "arxconfine.slice/z.service",
                       "arx.slice/arx.service", "arx.slice/arx-maintenance.slice/x.service",
                       "system.slice/docker-abc.scope/w.service"):
            self.assertEqual(profile.running_services(), sorted([WEB, PG15, APP, "a.slice/a-b.slice/a-b-c.slice/hondo.service"]))
            self.assertIn(PG15, profile._live_cgroups().values())
            self.assertIn("user.slice/user-1000.slice", profile._live_cgroups().values())      # el nivel 2, de todo
            self.assertIn("arx.slice/arx.service", profile._live_cgroups().values())

    def test_what_has_no_profile(self):
        no = ["system.slice/system-getty.slice/getty@tty1.service", "system.slice/system-modprobe.slice/modprobe@drm.service",
              "system.slice/system-sshd.slice/sshd@0-10.0.0.1:22-10.0.0.2:5000.service",
              "system.slice/system-systemd\\x2dfsck.slice/systemd-fsck@dev-sda1.service",
              "system.slice/system-eco.slice/eco@7-10.0.0.1:7-10.0.0.2:4000.service",        # Accept=yes: una por conexión
              "system.slice/system-eco.slice/eco@3-1200-0.service", "web.slice/run-u12.service"]
        for path in no:
            self.assertFalse(profile._wanted(path), path)
        for path in (WEB, PG15, APP, "system.slice/system-celery.slice/celery@3.service",
                     "system.slice/system-openvpn.slice/openvpn@cliente-2.service", "system.slice/sshd.service"):
            self.assertTrue(profile._wanted(path), path)


class Rules(unittest.TestCase):
    def test_every_level_has_what_level_two_has(self):
        for level in (3, 4, 5):
            text = "\n".join(profile._level_rules(level))
            self.assertNotIn("level 2", text)
            for needle in ("@deep", "add @seen4", "add @seen6", "add @seenp4", "@watched2", "@watched_obs",
                           "add @novel6", 'prefix "arxegr:"'):
                self.assertIn(needle, text)
            self.assertNotIn(" drop ", text)
            for fam in ("4", "6"):                                             # y el corte, en su cadena y su propia regla
                three = cutchain.deny(level, fam)
                for (note, count, cut), mine in ((three[:3], f"!= @ok{fam}"), (three[3:], f"@barred{fam}")):   # fuera, o quitado
                    self.assertIn(f"add @denied{fam} {{", note)
                    self.assertIn("limit rate 20/minute", note)
                    self.assertIn('counter name "cap_denied"', count)
                    self.assertEqual(cut, f"socket cgroupv2 level {level} @watched2 {cutchain.key(level, fam)} {mine} drop")
                    self.assertTrue(all(f"{mine} " in r for r in (note, count)))
                self.assertTrue(set(three) <= set(cutchain.rules()))

    def test_another_slice_at_level_two_only_needs_what_it_learns(self):
        rules = profile._level_rules(2)
        self.assertEqual(len(rules), 4)
        self.assertFalse([r for r in rules if "@watched" in r])                # las del nivel 2 ya están

    def test_the_rules_of_a_level_do_not_pass_for_the_general_ones(self):
        out = "\n".join(profile._level_rules(3))
        self.assertEqual(profile._seen_rule_state(out, "4"), (False, False, False))
        loaded = []
        with mock.patch.object(profile, "_nft_script", lambda text: loaded.append(text) or True):
            self.assertTrue(profile._egress_push_rules(out, ["ct", "state", "new"]))
        self.assertEqual(sum(t.count("@watched2") for t in loaded if "arxegr" in t), 4)

    def test_dns_and_volume_look_at_the_level_of_each_service(self):
        text = dnswatch.rules_text([WEB, PG15])
        self.assertIn(f'level 2 "{WEB}"', text)
        self.assertIn(f'level 3 "{PG15}" log prefix "arxdns:postgresql@15-main.service"', text)
        text = exfil.rules_text([WEB, PG15], "", {WEB: 1, PG15: 2}.get)
        self.assertIn(f'level 2 "{WEB}" counter', text)
        self.assertIn(f'level 3 "{PG15}" counter', text)


def shown(unit, args="/usr/bin/pg_ctlcluster --skip-systemctl-redirect {i} start", user="", env="", pid=0, cwd=""):
    """Lo que imprime `systemctl show` de una instancia, con sus datos de este arranque."""
    args = args.format(i=unit.partition("@")[2].removesuffix(".service"))
    return (f"ExecStart={{ path={args.split()[0]} ; argv[]={args} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid={pid} ; "
            f"code=(null) ; status=0/0 }}\nEnvironment={env}\nWorkingDirectory={cwd}\nUser={user}\nId={unit}\n")


class Kinds(unittest.TestCase):
    """Dos instancias son iguales si corren lo mismo, con la misma cuenta y del mismo paquete."""

    def same(self, a, b, **kw):
        texts = [profile._kind_text(shown(u, pid=i, **{k: v[i] if isinstance(v, tuple) else v for k, v in kw.items()}), u)
                 for i, u in enumerate((a, b))]
        return texts[0] == texts[1]

    def test_the_number_of_a_worker_does_not_make_it_different(self):
        self.assertTrue(self.same("postgresql@15-main.service", "postgresql@16-main.service"))
        for args in ("/usr/bin/celery worker -n w{i}@%h", "/usr/bin/x --id={i}", "/usr/bin/x {i}"):
            self.assertTrue(self.same("w@1.service", "w@12.service", args=args), args)
        self.assertTrue(self.same("w@1.service", "w@2.service", env=("N=1", "N=2")))

    def test_its_configuration_its_code_or_its_account_do(self):
        a, b = "uwsgi@tienda.service", "uwsgi@blog.service"
        self.assertFalse(self.same(a, b, args="/usr/bin/uwsgi --ini /etc/uwsgi/{i}.ini"))
        self.assertFalse(self.same(a, b, args="/usr/bin/gunicorn {i}.wsgi"))
        self.assertFalse(self.same(a, b, args="/usr/bin/uwsgi", user=("tienda", "blog")))
        self.assertFalse(self.same(a, b, args="/usr/bin/uwsgi", cwd=("/srv/tienda", "/srv/blog")))
        self.assertFalse(self.same("w@1.service", "w@2.service", args="/usr/bin/x -c /etc/x/{i}.conf"))
        self.assertFalse(self.same("w@1.service", "w@2.service", user=("u1", "u2")))
        self.assertFalse(self.same("w@1.service", "w@2.service", args=("/usr/bin/x", "/usr/bin/y")))

    def test_the_same_command_from_another_package_is_another_kind(self):
        a, b, c = (f"system.slice/system-w.slice/w@{i}.service" for i in (1, 2, 3))
        subjects = {a: {"package": "w"}, b: {"package": "w"}}
        with mock.patch.object(profile, "_kinds", lambda paths: dict.fromkeys(paths, "ExecStart=/usr/bin/w")):
            self.assertEqual(profile._alike([a, b], subjects), [[a, b]])
            for other in ("otro", None):
                self.assertEqual(profile._alike([a, b], {**subjects, b: {"package": other}}), [[a], [b]], other)
            self.assertEqual(profile._alike([a, b, c], subjects, {c: {"package": "otro"}}), [[a, b], [c]])   # y la que aún no es sujeto
            self.assertEqual(profile._alike([a, b, c], subjects, {c: {"package": "w"}}), [[a, b, c]])

    def test_common_is_what_two_do_or_a_person_accepted(self):
        for key in profile._SHARED_LISTS:
            kin = [{key: ["/a", "/b", "/b"]}, {key: ["/a", "/c"]}, {key: ["/d"], "accepted": {key: ["/d"]}}, {}]
            self.assertEqual(sorted(profile._common(kin)[key]), ["/a", "/d"], key)               # «/b» dos veces es de una sola
        for key in profile._SHARED_OPEN:
            self.assertEqual([profile._common([{key: True}, {key: x}])[key] for x in (True, False)], [True, False], key)

    def test_an_escaped_name_is_the_same_name(self):
        self.assertTrue(self.same("vpn@my\\x2dvpn.service", "vpn@otra.service", args=("/usr/sbin/vpn my-vpn", "/usr/sbin/vpn otra")))


class Sweeping(_Sweeps):
    """El barrido con PostgreSQL de plantilla y una aplicación en su slice."""

    def setUp(self):
        super().setUp()
        self.running = [WEB, PG15, APP]
        self.cgroup_ids.update({WEB: "100", PG15: "200", APP: "300", PG16: "201"})
        self.scripts = []
        run = self.fake.run

        def keep(argv, **kw):
            if kw.get("input"):
                self.scripts.append(kw["input"])
            elif list(argv)[:3] == ["nft", "add", "element"]:
                self.scripts.append(" ".join(map(str, argv)))
            return run(argv, **kw)
        self.units = {}                                               # unidad → lo que systemd dice de ella
        self.shown = []

        def show(argv, timeout=10):
            units = [str(a) for a in argv[4:]]
            self.shown.append(units)
            return "\n".join(shown(u, **self.units.get(u, {})) for u in units) if None not in [self.units.get(u, {}) for u in units] else None
        self.p._kind_cache.clear()
        self.addCleanup(self.p._kind_cache.clear)
        for p in (mock.patch.object(self.p.subprocess, "run", keep), mock.patch.object(self.p, "provenance_q", show)):
            p.start()
            self.addCleanup(p.stop)

    def el(self, path, ip="104.20.23.154", port=443):
        return f'"{path}" . tcp . {ip} . {port} timeout 1d expires 23h'

    def subs(self):
        return self.p.load()["subjects"]

    def test_they_are_learned_and_then_watched(self):
        self.sweep(0)
        self.assertEqual(set(self.subs()), {WEB, PG15, APP})
        text = "\n".join(self.scripts)
        for level in (3,):
            self.assertIn(f'comment "arx-level-{level}"', text)
        self.assertRegex(text, r'add element inet arx deep \{ .*' + re.escape(PG15))
        self.assertNotRegex(text, r'add element inet arx deep \{ [^}]*' + re.escape(WEB))   # a ese lo cubre la regla general
        self.fake.sets["seen4"].append(self.el(PG15, port=5432))
        self.sweep(self.p.SEEN_EVERY_S + STEP)
        self.assertEqual([k.rsplit("|", 1)[1] for k in self.subs()[PG15]["dest"]], ["5432"])
        self.sweep(10 * 86400 + 2 * STEP)
        self.assertEqual(self.subs()[PG15]["status"], "watching")
        self.assertIn(PG15, self.fake.watched_obs)
        self.fake.sets["novel4"].append(self.el(PG15, "45.9.148.99", 443))
        found = [f for f in self.sweep(10 * 86400 + 3 * STEP) if f["kind"] == "egress_profile"]
        self.assertEqual([f["item"] for f in found], [f"{PG15}|tcp|45.9.148.99|443"])
        self.assertTrue(self.p.accept(found[0]["item"]))

    def test_with_enforce_it_is_pinned_by_its_instance(self):
        self.enforce = True
        self.sweep(0)
        self.sweep(10 * 86400 + STEP)
        self.assertIn(PG15, self.pinned)
        self.assertIn(APP, self.pinned)

    def test_now_and_then_the_kernel_keeps_only_what_is_in_its_lists(self):
        looked = []
        with mock.patch.object(self.p, "_drop_leftover", lambda path, s: looked.append(path) or 0):
            for self.enforce in (False, True):
                self.p._save({})
                self.running = [WEB, PG15, APP]
                self.sweep(0)
                self.sweep(10 * 86400 + STEP)
                self.cgroup_ids["system.slice/nuevo.service"] = "400"                          # y uno que aún se observa
                self.running = [WEB, PG15, APP, "system.slice/nuevo.service"]
                self.sweep(10 * 86400 + 2 * STEP)
                looked.clear()
                at = 10 * 86400 + 3 * STEP
                times = []
                for i in range(2 * self.p.HOUSEKEEPING_EVERY_S // STEP):
                    before = len(looked)
                    self.sweep(at + i * STEP)
                    times.append(set(looked[before:]))
                self.assertEqual([t for t in times if t], [{WEB, PG15, APP}] * 2 if self.enforce else [])

    def test_the_rules_of_a_level_are_loaded_once(self):
        for i in range(20):
            self.sweep(i * STEP)
        self.assertEqual(sum(s.count("add rule") > 0 and 'arx-level-3"' in s for s in self.scripts), 1)
        self.r._tracking["epoch"] += 1                                # la tabla desapareció y volvió
        self.fake.chains.clear()
        self.p._setup_state.update(ok_at=None)
        self.sweep(20 * STEP)
        self.assertEqual(sum(s.count("add rule") > 0 and 'arx-level-3"' in s for s in self.scripts), 2)

    def test_without_its_rules_nobody_says_it_is_watched(self):
        with mock.patch.object(self.p, "_nft_script", lambda text: "arx-level" not in text):
            self.sweep(0)
        self.assertFalse(any("deep" in s and "add element" in s for s in self.scripts))
        self.assertEqual(self.p._deep_state["levels"], set())

    PG17 = "system.slice/system-postgresql.slice/postgresql@17-main.service"
    COMMON, ALONE = "tcp|104.20.23.0/24|5432", "tcp|104.20.24.0/24|6432"

    def learn(self):
        """PG15 y PG16 hablan con un destino; PG16, además, con otro."""
        self.running = [PG15, PG16]
        self.sweep(0)
        self.fake.sets["seen4"] += [self.el(PG15, "104.20.23.10", 5432), self.el(PG16, "104.20.23.11", 5432),
                                    self.el(PG16, "104.20.24.10", 6432)]
        self.sweep(self.p.SEEN_EVERY_S + STEP)

    def test_a_new_instance_knows_what_two_others_do(self):
        self.learn()
        self.sweep(10 * 86400 + 2 * STEP)
        self.cgroup_ids[self.PG17] = "202"
        self.running.append(self.PG17)
        self.sweep(10 * 86400 + 3 * STEP)
        s = self.subs()[self.PG17]
        self.assertEqual((s["status"], set(s["dest"])), ("observing", {self.COMMON}))        # lo de una sola no es de todas

    def test_a_new_instance_has_it_from_the_moment_it_is_seen(self):
        self.learn()
        subs = self.subs()
        new = {"unit": "postgresql@17-main.service", "package": subs[PG15].get("package"), "status": "observing", "dest": {}}
        got = self.p._like_its_kin(self.PG17, new, [PG15, PG16], subs)
        self.assertEqual((got["status"], set(got["dest"])), ("observing", {self.COMMON}))

    def test_a_new_instance_starts_where_the_others_are_if_all_they_know_is_common(self):
        self.running = [PG15, PG16]
        self.sweep(0)
        self.fake.sets["seen4"] += [self.el(PG15, "104.20.23.10", 5432), self.el(PG16, "104.20.23.11", 5432)]
        self.sweep(self.p.SEEN_EVERY_S + STEP)
        self.sweep(10 * 86400 + 2 * STEP)
        self.cgroup_ids[self.PG17] = "202"
        self.running.append(self.PG17)
        self.sweep(10 * 86400 + 3 * STEP)
        s = self.subs()[self.PG17]
        self.assertEqual((s["status"], s["unit"], set(s["dest"])), ("watching", "postgresql@17-main.service", {self.COMMON}))
        self.assertEqual(s["ids"], ["202"])
        self.assertIn(self.PG17, self.fake.watched_obs)

    def test_what_only_one_does_stays_with_it_until_another_does_it(self):
        self.learn()
        subs = self.subs()
        self.assertEqual((set(subs[PG15]["dest"]), set(subs[PG16]["dest"])), ({self.COMMON}, {self.COMMON, self.ALONE}))
        self.assertEqual(list(subs[PG16]["dest"][self.ALONE]["ips"]), ["104.20.24.10"])        # y la dirección, para volver a mirarla
        self.running.append(self.PG17)
        self.cgroup_ids[self.PG17] = "202"
        self.sweep(self.p.SEEN_EVERY_S + 2 * STEP)
        self.fake.sets["seen4"].append(self.el(PG15, "104.20.24.12", 6432))
        self.sweep(2 * self.p.SEEN_EVERY_S + 3 * STEP)
        self.assertEqual(set(self.subs()[self.PG17]["dest"]), {self.COMMON, self.ALONE})

    def test_a_watched_instance_that_does_what_another_learned_is_no_news(self):
        for self.enforce in (False, True):
            with self.subTest(self.enforce):
                self.p._save({})
                self.fake.sets.update(novel4=[], denied4=[])
                self.learn()
                self.sweep(10 * 86400 + 2 * STEP)
                self.pinned.clear()
                where = self.fake.sets["denied4" if self.enforce else "novel4"]
                where += [self.el(PG15, "104.20.24.13", 6432), self.el(PG15, "45.9.148.99", 443)]
                found = [f["target"]["ip"] for f in self.sweep(10 * 86400 + 3 * STEP) if f["kind"] == "egress_profile"]
                self.assertEqual(found, ["45.9.148.99"])
                self.assertIn(self.ALONE, self.subs()[PG15]["dest"])
                self.assertEqual(PG15 in self.pinned, self.enforce)       # y deja de cortarse ya

    def test_what_the_review_left_out_is_not_shared(self):
        self.learn()
        self.sweep(10 * 86400 + 2 * STEP)
        st = self.p.load()
        st["subjects"][PG16]["excluded"] = [self.ALONE]
        self.p._save(st)
        self.fake.sets["novel4"].append(self.el(PG15, "104.20.24.13", 6432))
        found = [f["target"]["ip"] for f in self.sweep(10 * 86400 + 3 * STEP) if f["kind"] == "egress_profile"]
        self.assertEqual(found, ["104.20.24.13"])

    def test_different_ones_share_nothing(self):
        pg16 = "postgresql@16-main.service"
        for change in ({"user": "otra"}, {"args": "/usr/bin/otro {i}"}, None):
            with self.subTest(change):
                self.p._save({})
                self.p._kind_cache.clear()
                self.units[pg16] = change                                  # None: systemd no contestó
                self.learn()
                self.sweep(10 * 86400 + 2 * STEP)
                self.assertTrue(self.p.accept(f"{PG15}|tcp|45.9.148.99|443"))
                self.fake.sets["novel4"].append(self.el(PG15, "104.20.24.13", 6432))
                found = [f["target"]["ip"] for f in self.sweep(10 * 86400 + 3 * STEP) if f["kind"] == "egress_profile"]
                self.assertEqual(found, ["104.20.24.13"])
                self.assertEqual(set(self.subs()[PG16]["dest"]), {self.COMMON, self.ALONE})

    def test_systemd_is_asked_once_an_hour_for_all_of_them(self):
        self.running = [PG15, PG16]
        for i in range(int(3600 // STEP)):
            self.sweep(i * STEP)
        self.assertEqual(self.shown, [["postgresql@15-main.service", "postgresql@16-main.service"]])
        self.sweep(3600 + 2 * STEP)
        self.assertEqual(len(self.shown), 2)

    def test_everything_accepted_for_one_is_for_all_the_same(self):
        self.running = [PG15, PG16]
        self.sweep(0)
        for act, item in ((self.p.accept_exec, "/usr/bin/a"), (self.p.accept_read, "/etc/shadow"), (self.p.accept_library, "/opt/l.so"),
                          (self.p.accept_library, "LD_PRELOAD=/opt/p.so"), (self.p.accept_domain, "a.example")):
            self.assertTrue(act(f"{PG15}|{item}"))
        self.assertTrue(self.p.accept_exec(f"{PG15}|/opt/x/b", scope="dir"))
        self.assertTrue(self.p.accept_exec(f"{PG15}|/opt/x/c", scope="children"))
        self.sweep(STEP)
        a, b = self.subs()[PG15], self.subs()[PG16]
        for key in ("execs", "exec_patterns", "exec_parents", "reads", "maps", "preload", "domains"):
            self.assertTrue(a[key], key)
            self.assertEqual(set(a[key]), set(b[key]), key)

    def test_what_is_accepted_for_one_is_for_all_the_same(self):
        self.running = [PG15, PG16]
        self.sweep(0)
        self.enforce = True
        self.sweep(10 * 86400 + 2 * STEP)
        self.pinned.clear()
        self.assertTrue(self.p.accept(f"{PG15}|tcp|45.9.148.99|443"))
        st = self.p.load()
        st["subjects"][PG16]["enforced"] = True
        self.p._save(st)
        self.pinned.clear()
        self.sweep(10 * 86400 + 3 * STEP)
        self.assertIn("tcp|45.9.148.0/24|443", self.subs()[PG16]["dest"])
        self.assertIn(PG16, self.pinned)                              # y vuelve a cargarse con lo nuevo

    def test_an_instance_gone_for_a_month_is_forgotten_if_there_are_others(self):
        self.running = [PG15, PG16]
        self.sweep(0)
        self.running = [PG15]
        self.sweep(STEP)
        self.sweep(20 * 86400)
        self.assertIn(PG16, self.subs())
        self.sweep(40 * 86400)
        self.assertNotIn(PG16, self.subs())
        self.running = []
        self.sweep(90 * 86400)
        self.assertIn(PG15, self.subs())                              # la única: se queda

    def test_dozens_of_instances_do_not_fill_it(self):
        self.running = [f"system.slice/system-celery.slice/celery@{i}.service" for i in range(60)]
        self.sweep(0)
        self.assertEqual(len(self.subs()), self.p.MAX_INSTANCES)

    def test_an_upgrade_keeps_what_was_learned(self):
        """Un `profiles.json` de antes: los sujetos que había siguen donde estaban, y los nuevos empiezan a observarse."""
        self.running = [WEB, "system.slice/foo@a.service"]
        self.sweep(0)
        st = self.p.load()
        for p in st["subjects"]:
            st["subjects"][p].update(status="watching", mode="fixed", watching_since=NOW.isoformat(),
                                     dest={"tcp|104.20.23.0/24|443": {"first": NOW.isoformat(), "n": 3}})
        self.p._save(st)
        self.running += [PG15]
        self.sweep(STEP)
        subs = self.subs()
        self.assertEqual({p: s["status"] for p, s in subs.items()},
                         {WEB: "watching", "system.slice/foo@a.service": "watching", PG15: "observing"})
        self.assertEqual(set(subs[WEB]["dest"]), {"tcp|104.20.23.0/24|443"})


class WhoWatchesASlice(unittest.TestCase):
    """Con el nivel 2 del cgroup, de una instancia de plantilla solo se ve su slice."""

    def view(self, loaded, names):
        subjects = {p: {"unit": p.rsplit("/", 1)[-1], "status": "watching", "mode": "fixed",
                        "watching_since": NOW.isoformat()} for p in loaded}
        ids = {i: p for i, p in enumerate(names, 100)}
        by = {p: i for i, p in ids.items()}
        elems = lambda name: [{"key": by[p].to_bytes(8, sys.byteorder)} for p in loaded] if name == "watched2" else []  # noqa: E731
        with mock.patch.object(profile, "_nl_elements", elems), \
                mock.patch.object(profile, "_live_cgroups", lambda fresh=False: ids):
            return profile.guard_view(subjects)

    def test_only_when_everything_in_it_is_watched(self):
        at = "system.slice/system-postgresql.slice"
        self.assertTrue(self.view([PG15], [at, PG15])(PG15))
        self.assertTrue(self.view([PG15], [at, PG15])(at))
        self.assertFalse(self.view([PG15], [at, PG15, PG16])(at))
        self.assertFalse(self.view([PG15], [at, PG15, at + "/otra.scope"])(at))
        self.assertFalse(self.view([], [at])(at))
        eyes = beacon._Eyes(False, None, 0.0, guards=self.view([PG15], [at, PG15]), subjects={})
        self.assertTrue(eyes.skip("uid:postgres", at))
        self.assertFalse(eyes.skip("session:bob", "user.slice/user-1000.slice"))
        self.assertFalse(eyes.skip("uid:postgres", None))


class Programs(unittest.TestCase):
    """Lo que lanzan: un servicio de otro slice empieza a verse, y primero aprende."""

    def ev(self, unit, exe="/usr/bin/sh", **kw):
        return {"pid": 4242, "start": 7, "exe": exe, "argv": [exe], "user": "www-data", "unit": unit, "ppid": 4000,
                "parent_exe": "/usr/sbin/nginx", "parent_title": "nginx", "parent_user": "www-data", **kw}

    def run_events(self, s, ev):
        now = NOW
        with mock.patch.object(execwatch, "drain", lambda: [ev]), mock.patch.object(profile, "_unit_execs", lambda u: set()), \
                mock.patch.object(profile, "_verified", lambda exe: False):
            return profile._exec_events({ev["unit"]: s} if s else {}, now, {}, {})

    def test_the_path_of_a_service_of_any_system_slice(self):
        for cg, unit in ((APP, APP), (PG15 + "/x", PG15), (WEB, WEB), ("web.slice/app.service", "web.slice/app.service"),
                         ("arx.slice/arx.service", "arx.slice/arx.service"), ("lxc/x/" + PG15, "lxc/x/" + PG15)):
            self.assertEqual(execwatch._SERVICE_RE.match(cg).group(1), unit)
        for cg in ("user.slice/user-1000.slice/user@1000.service/app.slice/x.service", "machine.slice/x.service",
                   "kubepods.slice/kubepods-burstable.slice/x.service", "system.slice/docker-abc.scope/x.service",
                   "user.slice/user-1000.slice/user@1000.service/web.slice/x.service"):
            self.assertIsNone(execwatch._SERVICE_RE.match(cg), cg)

    def test_while_it_learns_it_only_learns(self):
        s = {"unit": "tienda.service", "status": "observing"}
        self.assertEqual(self.run_events(s, self.ev(APP)), [])
        self.assertEqual(s["execs"], ["/usr/bin/sh"])
        self.assertEqual(self.run_events(None, self.ev(APP)), [])

    def test_afterwards_what_it_never_ran_is_said(self):
        s = {"unit": "tienda.service", "status": "watching", "exec_until": (NOW - timedelta(days=1)).isoformat(),
             "execs": ["/usr/bin/convert"]}
        (f,) = self.run_events(s, self.ev(APP))
        self.assertEqual(f["kind"], "unexpected_exec")
        self.assertEqual(self.run_events(s, self.ev(APP, exe="/usr/bin/convert")), [])

    def test_an_instance_of_a_template_stays_as_it_was(self):
        """Una base de datos que lanza una shell se dice también mientras aprende, y un script de /tmp nunca se aprende solo."""
        s = {"unit": "postgresql@15-main.service", "status": "observing"}
        (f,) = self.run_events(s, self.ev(PG15, parent_exe="/usr/lib/postgresql/15/bin/postgres", parent_user="postgres"))
        self.assertEqual(f["kind"], "unexpected_exec")
        self.assertIsNone(profile._scripts_of(PG15, s))
        self.assertIs(profile._scripts_of(WEB, s), s)
        self.assertIs(profile._scripts_of(APP, s), s)


class Accepting(unittest.TestCase):
    def test_every_accept_takes_the_path_of_an_instance(self):
        from test_nft_budget import _isolate
        _isolate(self)
        profile._save({"subjects": {PG15: {"unit": "postgresql@15-main.service", "status": "watching", "dest": {}}}})
        self.assertTrue(profile.accept_domain(f"{PG15}|example.com"))
        self.assertTrue(profile.accept_library(f"{PG15}|/usr/lib/x.so"))
        self.assertTrue(profile.accept_read(f"{PG15}|/etc/shadow"))
        self.assertTrue(profile.accept_exec(f"{PG15}|/usr/bin/sh"))
        s = profile.load()["subjects"][PG15]
        self.assertEqual((s["domains"], s["maps"], s["reads"], s["execs"]),
                         (["example.com"], ["/usr/lib/x.so"], ["/etc/shadow"], ["/usr/bin/sh"]))
        self.assertFalse(profile.accept_domain(f"{PG16}|example.com"))

    def test_the_dead_are_cleaned_from_every_set(self):
        live = {200: PG15}
        gone = []
        raws = {n: [{"key": (201).to_bytes(8, sys.byteorder), "key_end": None}, {"key": (200).to_bytes(8, sys.byteorder),
                                                                                 "key_end": None}]
                for n in ("watched2", "watched_obs", "seen_ports", "deep", "nested2")}
        listed = {n: [{"key": (i).to_bytes(8, "big") + b"\0" * (12 if n.endswith("4") else 24), "key_end": None} for i in (201, 200)]
                  for n in ("ok4", "ok6", "barred4", "barred6")}
        raws.update(listed)
        with mock.patch.object(profile, "_nl_elements", lambda n: raws.get(n, [])), \
                mock.patch.object(profile, "_live_cgroups", lambda fresh=False: live), \
                mock.patch.object(nftnl, "delete_elements", lambda n, keys: gone.append((n, keys)) or []):
            profile._cleanup_dead()
        self.assertEqual({n for n, _k in gone}, set(raws))
        self.assertTrue(all([x[:8] for x in k] == [(201).to_bytes(8, "big" if n in listed else sys.byteorder)] for n, k in gone))
        asked = []                                                                             # sin netlink: solo por lo que suele tener algo
        with mock.patch.object(profile, "_nl_elements", lambda n: None), mock.patch.object(profile, "_live_cgroups", lambda fresh=False: live), \
                mock.patch.object(profile, "_elements", lambda n: asked.append(n) or []), \
                mock.patch.object(profile, "_nft_out", lambda *a: asked.append(a[-1]) or ""):
            profile._cleanup_dead()
        self.assertEqual(asked, ["ok4", "ok6", "watched2", "watched_obs", "seen_ports", "deep"])


if __name__ == "__main__":
    unittest.main()
