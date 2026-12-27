"""0.1.2 · egreso: cada conexión de salida la mira el perfil de su servicio o la miran los vigías de conexiones.

  · `egress.place`: de quién es un cgroup (una unidad del sistema, una de usuario, una sesión), por su ruta;
  · `profile.guard_view`: qué servicios vigila de verdad su perfil ahora (cargados en el kernel, por destinos);
  · los demás se miran en `beacon` y `flowwatch`, con lo que hace falta para que lo legítimo no avise: su primera semana,
    lo que ya hacían, los nombres que resolvieron al arrancar, un aviso por servicio."""
import os
import random
import shutil
import sys
import tempfile
import time
import unittest
from array import array
from datetime import datetime, timezone
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import baseline, beacon, cgnames, dnstunnel, egress, egressbook, events, flowwatch, imds  # noqa: E402
from arx.modules import intrusion, netcover, nftnl, profile, selfprotect  # noqa: E402
from test_0112_limred_beacon import C2, NOW, feed, jittered, reset  # noqa: E402

DAY = 86400
WEB = "system.slice/nginx.service"
PG = "system.slice/system-postgresql.slice/postgresql@15-main.service"
USER_UNIT = "user.slice/user-1000.slice/user@1000.service/app.slice/sync.service"


def iso(t: float) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds")


def subject(unit: str, status: str = "observing", days: float = 20, **kw) -> dict:
    return {"unit": unit, "status": status, "first_seen": iso(NOW - days * DAY), "dest": {}, "package": "pkg", **kw}


def eyes(learning=False, since=None, subjects=None, guards=None, start=None, now=NOW):
    """Cómo se miran los servicios: `start`, cuándo arrancó el proceso más antiguo de su cgroup (None: no se sabe)."""
    return beacon._Eyes(learning, since, now, guards=guards or (lambda path, opened=None: False), subjects=subjects or {},
                        start=lambda path, exe=None: start)


class Places(unittest.TestCase):
    def test_a_user_unit_belongs_to_its_account_whatever_its_name(self):
        for tail in ("app.slice/sync.service", "app.slice/cron.service", "session.slice/nginx.service",
                     "app.slice/app-x.slice/x@1.service/sub/dir"):
            at = egress.place(f"user.slice/user-1000.slice/user@1000.service/{tail}")
            self.assertEqual((at.kind, at.uid), ("user-unit", 1000), tail)
        self.assertEqual(egress.place(USER_UNIT).unit, "sync.service")

    def test_a_system_unit_is_the_first_of_the_path(self):
        for path, unit, own in ((WEB, "nginx.service", WEB), (PG, "postgresql@15-main.service", PG),
                                ("web.slice/app.service", "app.service", "web.slice/app.service"),
                                (WEB + "/worker/otra.service", "nginx.service", WEB)):
            at = egress.place(path)
            self.assertEqual((at.kind, at.unit, at.path), ("unit", unit, own))

    def test_sessions_and_the_rest(self):
        self.assertEqual(egress.place("user.slice/user-1000.slice/session-4.scope")[:2], ("session", ""))
        self.assertEqual(egress.place("user.slice/user-1000.slice/user@1000.service/init.scope").kind, "session")
        for path in ("", None, "init.scope", "system.slice/docker-abc.scope", "user.slice"):
            self.assertEqual(egress.place(path).kind, "", path)

    def test_the_principal_says_whose_it_is(self):
        me = os.getuid()
        who, label = imds.principal({"uid": me, "via": "host"},
                                    f"user.slice/user-{me}.slice/user@{me}.service/app.slice/cron.service")
        name = imds._name(me)
        self.assertEqual(who, f"user-unit:{name}/cron.service")
        self.assertIn(name, label)
        self.assertEqual(imds.principal({"uid": 0, "via": "host"}, WEB)[0], "unit:nginx.service")
        self.assertEqual(imds.principal({"uid": 0, "via": "host"}, "system.slice/cron.service")[0], "cron:root")

    def test_one_off_units_are_one_for_what_is_learned(self):
        self.assertEqual(egress.stable("run-u12.service"), "run-*.service")
        self.assertEqual(egress.stable("run-p81-i900.service"), "run-*.service")
        self.assertEqual(egress.stable("runner.service"), "runner.service")

    def test_arx_is_where_systemd_has_it(self):
        there = {"arx.service": "/arx.slice/arx.service", "arx-gate.service": "/system.slice/arx-gate.service", "arx-dnsearly.service": ""}
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", there.get):
            for path, own in (("arx.slice/arx.service", True), ("arx.slice/arx-gate.service/sub", False), ("system.slice/arx-gate.service/sub", True), ("arx.slice/arx-dnsearly.service", False),
                              ("system.slice/arx-gate.service", True), ("system.slice/arx.service", False), ("arx.slice/otra.service", False),
                              ("system.slice/system-x.slice/arx.service", False), ("web.slice/arx.service", False), (WEB, False), (None, False),
                              ("user.slice/user-1000.slice/user@1000.service/arx.slice/arx.service", False)):
                self.assertEqual(egress.own(path), own, path)
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: None):       # systemd no contesta: se mira
            self.assertFalse(egress.own("arx.slice/arx.service"))


class WhoWatches(unittest.TestCase):
    """`profile.guard_view`: solo lo que el kernel compara ahora con un perfil por destinos."""

    def view(self, subjects, watched=(), obs=(), fail=False):
        ids = {p: i for i, p in enumerate({*watched, *obs, WEB, "system.slice/app.service"}, 100)}
        sets = {"watched2": watched, "watched_obs": obs}
        elems = (lambda name: None) if fail else \
            (lambda name: [{"key": ids[p].to_bytes(8, sys.byteorder)} for p in sets[name]])
        with mock.patch.object(profile, "_nl_elements", elems), \
                mock.patch.object(profile, "_live_cgroups", lambda fresh=False: {i: p for p, i in ids.items()}):
            return profile.guard_view(subjects)

    def test_only_a_service_watched_by_destinations_and_loaded(self):
        good = subject("nginx.service", "watching", mode="fixed", watching_since=iso(NOW - DAY))
        self.assertTrue(self.view({WEB: good}, watched=[WEB])(WEB))
        self.assertTrue(self.view({WEB: good}, obs=[WEB])(WEB))
        self.assertTrue(self.view({WEB: good}, watched=[WEB])(WEB + "/worker"))
        self.assertFalse(self.view({WEB: good})(WEB))                                          # no está en el kernel
        self.assertFalse(self.view({WEB: {**good, "status": "observing"}}, watched=[WEB])(WEB))
        self.assertFalse(self.view({WEB: {**good, "mode": "ports"}}, watched=[WEB])(WEB))
        self.assertFalse(self.view({}, watched=[WEB])(WEB))
        self.assertTrue(self.view({WEB: {**good, "mode": "none"}}, watched=[WEB])(WEB))

    def test_what_is_only_observed_is_never_watched(self):
        path = "system.slice/docker.service"
        s = subject("docker.service", "watching", mode="fixed", watching_since=iso(NOW - DAY))
        self.assertFalse(self.view({path: s}, watched=[path])(path))

    def test_a_user_unit_never_passes_for_the_service_of_its_name(self):
        good = subject("nginx.service", "watching", mode="fixed", watching_since=iso(NOW - DAY))
        view = self.view({WEB: good}, watched=[WEB])
        self.assertFalse(view("user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service"))
        self.assertFalse(view("web.slice/nginx.service"))

    def test_a_connection_from_before_it_started_watching_is_not_its_job(self):
        good = subject("nginx.service", "watching", mode="fixed", watching_since=iso(NOW - 3600))
        view = self.view({WEB: good}, watched=[WEB])
        self.assertTrue(view(WEB, NOW - 60))
        self.assertFalse(view(WEB, NOW - 2 * 3600))

    def test_when_the_kernel_does_not_answer_it_trusts_what_it_loaded(self):
        good = subject("nginx.service", "watching", mode="fixed", watching_since=iso(NOW - DAY))
        profile._obs_pinned.clear()
        self.assertFalse(self.view({WEB: good}, fail=True)(WEB))
        self.assertTrue(self.view({WEB: {**good, "enforced": True}}, fail=True)(WEB))
        profile._obs_pinned[WEB] = ("7", [])
        self.addCleanup(profile._obs_pinned.clear)
        self.assertTrue(self.view({WEB: good}, fail=True)(WEB))

    def test_a_missing_set_is_not_an_answer_that_says_yes(self):
        good = subject("nginx.service", "watching", mode="fixed", watching_since=iso(NOW - DAY))
        with mock.patch.object(profile, "_nl_elements", lambda name: nftnl.ABSENT), \
                mock.patch.object(profile, "_live_cgroups", lambda fresh=False: {}):
            self.assertFalse(profile.guard_view({WEB: good})(WEB))


def drive(path: str, hours: float = 8, uid: int = 1000, dst: str = C2, seed: int = 41) -> None:
    """Una sola conexión que habla por dentro con su ritmo, desde el cgroup `path`."""
    beats, segs, acked = set(jittered(4, 0.6, hours, random.Random(seed))), 0, 0
    for minute in range(int(hours * 60) + 1):
        if minute in beats:
            segs, acked = segs + 2, acked + 420
        flowwatch.note([{"cookie": hash((path, dst)) & 0xFFFF, "uid": uid, "dst": dst, "dport": 443, "sport": 40000,
                         "inode": 777, "data_segs_out": segs, "bytes_acked": acked, "mark": 0, "cgroup": 77}],
                       NOW - hours * 3600 + minute * 60, listening={22, 80})


class LongConnections(unittest.TestCase):
    """Una conexión persistente, según de quién sea."""

    def setUp(self):
        reset(self)

    def look(self, path, learning=False, known=(), e=None, **kw):
        drive(path)
        with mock.patch.object(flowwatch, "_cgroup_path", lambda cg, **k: path):
            return flowwatch.analyze(learning, known, now=NOW, force=True, eyes=e or eyes(learning=learning, **kw))

    def test_a_user_unit_is_looked_at_like_its_account(self):
        (f,), _l = self.look(USER_UNIT)
        self.assertEqual((f["kind"], f["sev"]), ("beacon", "high"))                   # una dirección sin nombre
        self.assertTrue(f["target"]["principal"].startswith("user-unit:"), f["target"])
        self.assertTrue(f["target"]["principal"].endswith("/sync.service"))

    def test_a_service_without_a_working_profile_is_looked_at(self):
        for path in (WEB, PG, "web.slice/app.service", "system.slice/docker.service"):
            reset(self)
            found, _l = self.look(path)
            self.assertEqual([f["kind"] for f in found], ["beacon"], path)
            self.assertEqual(found[0]["target"]["principal"], "unit:" + path.rsplit("/", 1)[-1])

    def test_a_service_its_profile_watches_is_left_to_it(self):
        asked = []
        found, learn = self.look(WEB, guards=lambda path, opened=None: asked.append((path, opened)) or True)
        self.assertEqual((found, learn), ([], []))
        self.assertEqual(asked[0][0], WEB)
        self.assertAlmostEqual(asked[0][1], NOW - 8 * 3600, delta=61)     # y se le pregunta por cuándo se abrió

    def test_arx_own_service_is_not_looked_at(self):
        with mock.patch.object(selfprotect, "systemd_unit_cgroup", lambda unit: f"/arx.slice/{unit}"):
            self.assertEqual(self.look("arx.slice/arx.service")[0], [])

    def test_a_bare_address_of_a_service_is_only_said_when_the_dns_was_watched_since_it_started(self):
        (f,), _l = self.look(WEB, start=NOW - 9 * 3600)            # arrancó hace 9 h, con el DNS a la vista
        self.assertEqual((f["sev"], f["target"]["literal_ip"]), ("high", True))
        for start in (None, NOW - 3 * DAY):                        # no se sabe, o antes de lo que se recuerda
            reset(self)
            (f,), _l = self.look(WEB, start=start)
            self.assertEqual((f["sev"], f["target"]["literal_ip"]), ("med", False), start)

    def test_a_service_that_learns(self):
        dnstunnel._resolved[C2] = ("metrics.example", NOW)
        with mock.patch.object(time, "time", lambda: NOW):
            found, learn = self.look(WEB, learning=True)
        self.assertEqual((found, learn), ([], ["unit:nginx.service|metrics.example|443"]))

    def test_an_ssh_client_does_not_count_even_when_the_socket_says_its_cgroup(self):
        with mock.patch.object(flowwatch, "_owner_pids", lambda inodes, proc="/proc": {777: 4242}), \
                mock.patch.object(flowwatch, "_ssh_client", lambda pid: pid == 4242):
            self.assertEqual(self.look("user.slice/user-1000.slice/session-4.scope")[0], [])
            reset(self)
            self.assertEqual(self.look("system.slice/tunnel.service")[0], [])

    def test_the_owner_of_a_connection_is_only_searched_for_what_will_be_said(self):
        asked = []
        with mock.patch.object(flowwatch, "_owner_pids", lambda inodes, proc="/proc": asked.append(set(inodes)) or {}):
            self.look(WEB, known=("unit:nginx.service|" + C2 + "|443",))
            reset(self)
            self.assertEqual(self.look(PG, known=("unit:postgresql@14-main.service|" + C2 + "|443",))[0], [])     # de otra instancia
            reset(self)
            self.look(WEB)
        self.assertEqual(asked, [set(), set(), {777}])


class Services(unittest.TestCase):
    """Conexiones nuevas y periódicas de un servicio que ningún perfil vigila."""
    PATHS = {7: WEB, 8: "system.slice/telegraf.service"}

    def setUp(self):
        reset(self)
        p = mock.patch.object(time, "time", lambda: NOW)
        p.start()
        self.addCleanup(p.stop)

    def poll(self, *dsts, cg=7, port=443, every=5, hours=7, uid=33):
        for dst in dsts:
            feed(("out", uid, cg, dst, port), range(0, hours * 60, every), NOW - hours * 3600)

    def named(self, *ips, zone="svc{}.example"):
        for i, ip in enumerate(ips):
            dnstunnel._resolved[ip] = (zone.format(i), NOW)

    def look(self, learning=False, known=(), **kw):
        beacon._state["told"] = {}
        egressbook.reset()                                         # como si fuera la primera vez
        return beacon.analyze(learning, known, cgroup_path=self.PATHS.get, now=NOW, force=True,
                              eyes=eyes(learning=learning, **kw))[:2]

    def test_a_named_destination_is_medium_and_can_be_accepted(self):
        self.named("93.184.216.10")
        self.poll("93.184.216.10")
        (f,), _l = self.look()
        self.assertEqual((f["sev"], f["item"]), ("med", "unit:nginx.service|svc0.example|443"))
        self.assertEqual(self.look(known=(f["item"],))[0], [])

    def test_the_first_week_of_a_packaged_service_is_learned(self):
        self.named("93.184.216.10")
        self.poll("93.184.216.10")
        young, old = subject("nginx.service", days=2), subject("nginx.service", days=8)
        self.assertEqual(self.look(subjects={WEB: young}), ([], ["unit:nginx.service|svc0.example|443"]))
        self.assertEqual(len(self.look(subjects={WEB: old})[0]), 1)
        self.assertEqual(len(self.look(subjects={WEB: {**young, "package": None}})[0]), 1)   # sin paquete: se dice

    def test_what_it_did_before_arx_looked_is_learned_even_without_a_name(self):
        self.poll(C2)
        key = f"tcp|{profile._net_of(C2)}|443"
        since = NOW - DAY
        before = subject("nginx.service", dest={key: {"first": iso(NOW - 9 * DAY), "n": 4}})
        after = subject("nginx.service", dest={key: {"first": iso(NOW - 3600), "n": 4}})
        kw = {"since": since, "start": NOW - 8 * 3600}
        self.assertEqual(self.look(True, subjects={WEB: before}, **kw), ([], [f"unit:nginx.service|{C2}|443"]))
        found, learn = self.look(True, subjects={WEB: after}, **kw)
        self.assertEqual((learn, [(f["sev"], f["target"]["literal_ip"]) for f in found]), ([], [("med", True)]))
        (f,), _l = self.look(subjects={WEB: after}, **kw)                                    # y después de aprender, alto
        self.assertEqual(f["sev"], "high")

    def test_a_bad_reputation_is_never_learned(self):
        self.named("93.184.216.10")
        self.poll("93.184.216.10")
        with mock.patch.object(beacon, "_bad_reputation", lambda ip: True):
            found, learn = self.look(True)
        self.assertEqual(([f["sev"] for f in found], learn), (["high"], []))
        # ni aunque el servicio ya hablara con ella
        key = f"tcp|{profile._net_of('93.184.216.10')}|443"
        before = subject("nginx.service", dest={key: {"first": iso(NOW - 9 * DAY), "n": 4}})
        with mock.patch.object(beacon, "_bad_reputation", lambda ip: True):
            found, learn = self.look(True, subjects={WEB: before}, since=NOW - DAY)
        self.assertEqual(([f["sev"] for f in found], learn), (["high"], []))

    def test_one_notice_per_service_and_one_accept_for_all(self):
        ips = ["93.184.216.10", "93.184.217.10", "93.184.218.10"]
        self.named(*ips)
        self.poll(*ips)
        (f,), _l = self.look()
        self.assertEqual(f["target"]["count"], 3)
        self.assertNotIn("ip", f["target"])                       # ninguno de los tres es «el» destino
        for i in range(3):
            self.assertIn(f"svc{i}.example:443", f["detail"])
        self.assertIn("nginx.service", f["detail"])
        baseline.save({"meta": {"sealed": True}, "sets": {}})
        self.assertTrue(baseline.accept(beacon.SET_KEY, f["item"]))
        known = baseline.load()["sets"][beacon.SET_KEY]
        self.assertEqual(sorted(known), [f"unit:nginx.service|svc{i}.example|443" for i in range(3)])
        self.assertEqual(self.look(known=known)[0], [])

    def test_a_proxy_or_a_monitor_is_said_once(self):
        ips = [f"93.184.{i}.10" for i in range(100, 100 + egress.MANY_DESTS)]
        self.named(*ips)
        self.poll(*ips, cg=8)
        (f,), _l = self.look()
        self.assertEqual(f["item"], "unit:telegraf.service|any|443")
        self.assertEqual(self.look(known=(f["item"],))[0], [])
        dnstunnel._resolved.clear()                                # lo que no tiene nombre se sigue diciendo
        found, _l = self.look(known=(f["item"],), start=NOW - 8 * 3600)
        self.assertTrue(found and all(x["sev"] == "high" for x in found))

    def test_one_more_site_of_a_monitor_is_not_news(self):
        """Un monitor con ocho sitios aprendidos: el noveno no se dice; una dirección sin nombre, sí."""
        known = [f"unit:nginx.service|web{i}.example|443" for i in range(beacon.MANY_KNOWN)]
        self.named("93.184.216.10")
        self.poll("93.184.216.10")
        self.assertEqual(self.look(known=known)[0], [])
        self.assertEqual(len(self.look(known=known[1:])[0]), 1)
        self.assertEqual(len(self.look(known=[k.replace("|443", "|8443") for k in known])[0]), 1)     # de otro puerto
        dnstunnel._resolved.clear()
        (f,), _l = self.look(known=known, start=NOW - 8 * 3600)
        self.assertEqual(f["sev"], "high")

    def test_a_destination_is_said_once(self):
        """Ni otra vez al día siguiente, ni por cada dirección del mismo nombre, ni agrupado con otros."""
        self.named("93.184.216.10", "93.184.217.10", zone="svc.example")
        self.poll("93.184.216.10", "93.184.217.10")
        found, _l = self.look()
        self.assertEqual([f["item"] for f in found], ["unit:nginx.service|svc.example|443"])
        beacon._state["told"] = {}
        self.named("93.184.218.10", zone="otro.example")
        self.poll("93.184.218.10")
        found = beacon.analyze(False, (), cgroup_path=self.PATHS.get, now=NOW, force=True, eyes=eyes())[0]
        self.assertEqual([f["item"] for f in found], ["unit:nginx.service|otro.example|443"])
        self.assertTrue(egressbook.said("unit:nginx.service|svc.example|443", NOW + 29 * DAY))
        self.assertFalse(egressbook.said("unit:nginx.service|svc.example|443", NOW + 31 * DAY))

    def test_infrastructure_several_accounts_use_does_not_count(self):
        self.named("93.184.216.10")
        for uid, cg in ((33, 7), (998, 8), (1001, None)):
            self.poll("93.184.216.10", cg=cg, uid=uid)
        found, _l = self.look()
        self.assertEqual([f["target"]["principal"].split(":")[0] for f in found], ["uid"])   # la cuenta, como siempre

    def test_services_do_not_take_the_close_watch_from_accounts(self):
        ips = [f"93.184.{i}.10" for i in range(100, 100 + beacon.WATCH_MAX + 4)]
        self.named(*ips, "93.184.99.10")
        self.poll(*ips, hours=3)
        self.poll("93.184.99.10", cg=None, uid=1001, hours=3)
        *_, watch = beacon.analyze(False, (), cgroup_path=self.PATHS.get, now=NOW, force=True, eyes=eyes())
        self.assertEqual(watch[0], (1001, "93.184.99.10", 443))
        self.assertEqual(len(watch), 1 + beacon.WATCH_MAX // 2)
        for name in ("ana", None):                                # con nombre en este host o sin él
            with mock.patch("pwd.getpwuid", mock.Mock(return_value=mock.Mock(pw_name=name)) if name else mock.Mock(side_effect=KeyError)):
                *_, watch = beacon.analyze(False, (beacon._item(f"uid:{name or 1001}", "93.184.99.10", 443),),
                                           cgroup_path=self.PATHS.get, now=NOW, force=True, eyes=eyes())
            self.assertNotIn((1001, "93.184.99.10", 443), watch)  # lo aceptado no hace falta medirlo

    def test_a_service_is_a_weak_signal_in_its_account_story(self):
        t = {"principal": "unit:nginx.service", "user": "www-data"}
        self.assertEqual(intrusion.signal_of({"kind": "beacon", "sev": "high", "target": t})[1], 2)
        t = {"principal": "user-unit:bob/x.service", "user": "bob"}
        self.assertEqual(intrusion.signal_of({"kind": "beacon", "sev": "high", "target": t})[1], 3)

    def test_the_network_is_not_told_about_a_service(self):
        f = {"kind": "beacon", "target": {"principal": "unit:agent.service", "ip": C2, "port": 443, "period_s": 60,
                                          "beats": 50, "tests": 3, "literal_ip": True}}
        self.assertIsNone(beacon.report_entry(f))
        f["target"]["principal"] = "user-unit:bob/x.service"
        self.assertIsNotNone(beacon.report_entry(f))


class CgroupNames(unittest.TestCase):
    """De qué servicio es cada cgroup, aunque ya haya terminado; y todos los de un servicio cuentan como uno."""

    def setUp(self):
        reset(self)
        self.root = tempfile.mkdtemp(prefix="cg-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.told = []
        for name, value in (("ROOT", self.root), ("_names", {}), ("_first", {}), ("_inside", {}), ("_together", {}),
                            ("_state", {"at": None, "thread": None, "tell": self.told.append})):
            p = mock.patch.object(cgnames, name, value)
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(f"{self.root}/system.slice/nginx.service")

    def born(self, path: str) -> int:
        os.makedirs(f"{self.root}/{path}")
        return os.stat(f"{self.root}/{path}").st_ino

    def test_the_manager_of_each_account_only_wakes(self):
        heard, watched = [], []
        app = "user.slice/user-1001.slice/user@1001.service/app.slice"
        self.born(app)
        w = cgnames._Watch.__new__(cgnames._Watch)
        w.add = lambda rel: watched.append(rel) or True
        cgnames._state["born"] = heard.append
        w.arm()
        self.assertIn(app, watched)
        self.born(f"{app}/libpod-x.scope")
        w.born(app, "libpod-x.scope")
        self.assertEqual(heard[-1], f"{app}/libpod-x.scope")
        self.assertNotIn(f"{app}/libpod-x.scope", cgnames._names.values())
        self.born("user.slice/user-1002.slice/user@1002.service")
        w.born("user.slice", "user-1002.slice")
        self.assertIn("user.slice/user-1002.slice/user@1002.service", watched)
        self.assertIn("user.slice/user-1002.slice", cgnames._names.values())

    def test_a_finished_one_keeps_its_name(self):
        ino = self.born("system.slice/copia.service")
        self.assertEqual(cgnames.path(ino, 100.0), "system.slice/copia.service")
        os.rmdir(f"{self.root}/system.slice/copia.service")
        self.assertEqual(cgnames.path(ino, 900.0), "system.slice/copia.service")
        self.assertIsNone(cgnames.path(None))
        self.assertEqual(netcover.cgroup_path(ino), "system.slice/copia.service")

    def test_an_unknown_one_is_looked_up_every_so_often(self):
        cgnames.path(1, 100.0)
        ino = self.born("system.slice/tarde.service")
        self.assertIsNone(cgnames.path(ino, 100.0 + cgnames.RESCAN_S - 1))
        self.assertEqual(cgnames.path(ino, 100.0 + cgnames.RESCAN_S), "system.slice/tarde.service")

    def test_every_run_of_a_service_is_the_same_one(self):
        for ino in (11, 12, 13):
            cgnames.note("system.slice/copia.service", ino)
        cgnames.note(WEB, 14)
        self.assertEqual([cgnames.same(i, 100.0) for i in (11, 12, 13, 14, 99, None)], [11, 11, 11, 14, 99, None])

    def test_the_running_ones_are_not_forgotten(self):
        web = os.stat(f"{self.root}/{WEB}").st_ino
        cgnames.note(WEB, web)
        with mock.patch.object(cgnames, "KEEP", 20):
            for i in range(60):
                cgnames.note(f"system.slice/run-u{i}.service", 10 ** 12 + i)
        self.assertLessEqual(len(cgnames._names), 21)
        self.assertEqual(cgnames._names[web], WEB)
        self.assertEqual(cgnames._names[10 ** 12 + 59], "system.slice/run-u59.service")
        self.assertTrue(set(cgnames._first.values()) <= set(cgnames._names))

    def event(self, wd: int, mask: int, name: str = "") -> bytes:
        raw = name.encode() + b"\0" * (16 - len(name) % 16) if name else b""
        return cgnames._EVENT.pack(wd, mask, 0, len(raw)) + raw

    def test_each_new_one_is_noted_as_it_is_born(self):
        wds = iter(range(1, 50))
        libc = mock.Mock(inotify_init1=lambda flags: 77, inotify_add_watch=lambda fd, path, mask: next(wds))
        w = cgnames._Watch(libc)
        self.assertTrue(w.arm())
        self.assertEqual(w.dirs, {1: "", 2: "system.slice"})
        ino = self.born("system.slice/copia.service")
        w.handle(self.event(2, events.IN_CREATE, "copia.service") + self.event(2, events.IN_CREATE, "ya-no.service"))
        self.assertEqual(cgnames._names[ino], "system.slice/copia.service")
        ino = self.born("web.slice/app.service")                       # un slice nuevo, con lo que ya tiene dentro
        w.handle(self.event(1, events.IN_CREATE, "web.slice"))
        self.assertEqual((w.dirs[3], cgnames._names[ino]), ("web.slice", "web.slice/app.service"))
        w.handle(self.event(3, events.IN_IGNORED))
        self.assertNotIn(3, w.dirs)
        ino = self.born("system.slice/perdido.service")
        w.handle(self.event(-1, events.IN_Q_OVERFLOW))                 # se perdieron avisos: se vuelve a mirar todo
        self.assertEqual(cgnames._names[ino], "system.slice/perdido.service")

    def test_it_watches_the_copy_the_open_root_or_the_test_tree(self):
        seen = []
        libc = mock.Mock(inotify_init1=lambda flags: 77, inotify_add_watch=lambda fd, path, mask: seen.append(path) or 1)
        cgnames._Watch(libc).add("a.slice")
        self.assertEqual(seen.pop(), os.fsencode(f"{cgnames.ROOT}/a.slice"))
        top, none = selfprotect.CGROUP_ROOT, selfprotect._NO_TREE
        for tree, root, want in (("/proc/self/fd/7", f"{top}/unified", "/proc/self/fd/7"),
                                 (none, f"{top}/unified", f"{top}/unified"), (none, top, top), (none, None, top)):
            with mock.patch.object(cgnames, "ROOT", top), mock.patch.object(selfprotect, "cg_tree_dir", return_value=tree), \
                    mock.patch.object(selfprotect, "_cg_root", return_value=root and mock.Mock(path=root)):
                cgnames._Watch(libc).add("a.slice")
            self.assertEqual(seen.pop(), os.fsencode(f"{want}/a.slice"))

    SLICE = "system.slice/system-uwsgi.slice"

    def test_the_slice_of_a_template_has_its_services_one_level_down(self):
        for rel, want in ((self.SLICE, True), ("web.slice/web-a.slice", True), (WEB, False), ("system.slice", False),
                          (f"{self.SLICE}/a.slice", False), ("user.slice/user-1000.slice", False),
                          ("kubepods.slice/kubepods-burstable.slice", False)):
            self.assertIs(cgnames.nests(rel), want, rel)

    def test_each_instance_has_its_name_and_its_slice_is_told(self):
        one = self.born(f"{self.SLICE}/uwsgi@1.service")
        wds = iter(range(1, 50))
        w = cgnames._Watch(mock.Mock(inotify_init1=lambda flags: 77, inotify_add_watch=lambda fd, path, mask: next(wds)))
        w.arm()
        self.assertEqual((sorted(w.dirs.values()), self.told), (["", "system.slice", self.SLICE], [[self.SLICE]]))
        self.assertEqual((cgnames.nested(), cgnames.path(one)), ([self.SLICE], f"{self.SLICE}/uwsgi@1.service"))
        two = self.born(f"{self.SLICE}/uwsgi@2.service")
        w.handle(self.event(next(k for k, v in w.dirs.items() if v == self.SLICE), events.IN_CREATE, "uwsgi@2.service"))
        self.assertEqual((cgnames.path(two), len(self.told)), (f"{self.SLICE}/uwsgi@2.service", 1))
        self.assertEqual((cgnames.same(one), cgnames.same(two)), (one, two))
        three = self.born("system.slice/system-celery.slice/celery@1.service")                # nace el slice, con uno dentro
        w.handle(self.event(2, events.IN_CREATE, "system-celery.slice"))
        self.assertEqual((cgnames._names[three], self.told[1:]), ("system.slice/system-celery.slice/celery@1.service",
                                                                  [["system.slice/system-celery.slice"]]))
        self.assertIn("system.slice/system-celery.slice", w.dirs.values())
        self.born("a.slice/a-b.slice/x.service")                                                # un slice de primer nivel, con todo dentro
        w.handle(self.event(1, events.IN_CREATE, "a.slice"))
        self.assertEqual(self.told[-1], ["a.slice/a-b.slice"])
        with mock.patch.dict(cgnames._state, tell=mock.Mock(side_effect=ValueError("x"))):       # se cuenta y se sigue
            self.born("b.slice/b-c.slice/x.service")
            w.handle(self.event(1, events.IN_CREATE, "b.slice"))
        self.assertIn("b.slice/b-c.slice/x.service", cgnames._names.values())

    def test_one_instance_per_connection_counts_as_one(self):
        """Cada una estrena nombre, habla una vez y termina: solo juntas dicen algo."""
        up = self.born(self.SLICE)
        cgnames.note(self.SLICE, up)
        ids = []
        for i in range(2 * cgnames.ONE_SHOTS):
            ids.append(10 ** 6 + i)
            cgnames.note(f"{self.SLICE}/uwsgi@{i}-10.0.0.5:4{i:03}.service", ids[-1])
        self.assertEqual({cgnames.same(i) for i in ids}, {up})
        self.assertEqual(cgnames.same(up), up)

    def test_many_instances_that_last_are_each_its_own(self):
        cgnames.note(self.SLICE, self.born(self.SLICE))
        ids = []
        for i in range(3 * cgnames.ONE_SHOTS):
            ids.append(self.born(f"{self.SLICE}/uwsgi@{i}.service"))
            cgnames.note(f"{self.SLICE}/uwsgi@{i}.service", ids[-1])
        self.assertEqual([cgnames.same(i) for i in ids], ids)
        for i in range(3 * cgnames.ONE_SHOTS):                                                 # reiniciadas: las mismas
            cgnames.note(f"{self.SLICE}/uwsgi@{i}.service", 10 ** 6 + i)
        self.assertEqual([cgnames.same(10 ** 6 + i) for i in range(3 * cgnames.ONE_SHOTS)], ids)

    def test_two_instances_that_beat_apart_are_not_one_beat(self):
        """Cada una llama a su ritmo; juntas parecían otro."""
        for i, ino in ((1, 71), (2, 72)):
            cgnames.note(f"{self.SLICE}/uwsgi@{i}.service", ino)
        beacon.ingest([(("out", 33, 71, C2, 443), 1), (("out", 33, 72, C2, 443), 1)], NOW - 60)
        self.assertEqual(sorted(k[2] for k in beacon._series), [71, 72])
        self.assertEqual(beacon.principal(("out", 33, 71, C2, 443), netcover.cgroup_path)[0], "unit:uwsgi@1.service")

    @unittest.skipUnless(sys.platform.startswith("linux"), "inotify")
    def test_with_the_real_inotify(self):
        self.addCleanup(cgnames.stop)
        self.assertTrue(cgnames.start())
        ino = self.born("system.slice/copia.service")
        limit = time.monotonic() + 10
        while ino not in cgnames._names and time.monotonic() < limit:
            time.sleep(0.02)
        self.assertEqual(cgnames._names.get(ino), "system.slice/copia.service")

    def test_a_timer_job_that_calls_every_five_minutes_is_one_service(self):
        """Cada vuelta estrena cgroup y termina en un segundo: al leer lo anotado ya no está."""
        start, live = NOW - 7 * 3600, {}
        for i in range(0, 7 * 60):
            now = start + i * 60
            if i % 5 == 0:
                cgnames.note("system.slice/informe.service", 1000 + i)
                live[("out", 0, 1000 + i, C2, 443)] = i
            live = {k: at for k, at in live.items() if i - at < 20}    # como caducan en el núcleo
            beacon.ingest([(k, 1) for k in live], now)
        self.assertEqual([k[2] for k in beacon._series], [1000])
        self.assertEqual(len(beacon._series[("out", 0, 1000, C2, 443)]["m"]), 84)
        found = beacon.analyze(False, (), cgroup_path=netcover.cgroup_path, now=NOW, force=True, eyes=eyes(start=NOW - 60))[0]
        self.assertEqual([f["target"]["principal"] for f in found], ["unit:informe.service"])

    def test_two_instances_of_another_account_are_two_series(self):
        """Comparten el nivel 2 (el slice de su plantilla): las distingue la cuenta."""
        at = "system.slice/system-uwsgi.slice"
        cgnames.note(at, 70)
        beacon.ingest([(("out", uid, 70, C2, 443), 1) for uid in (1001, 1002)], NOW - 60)
        beacon.ingest([(("out", 1001, 70, C2, 443), 2), (("out", 1002, 70, C2, 443), 1)], NOW)
        self.assertEqual({k[1]: len(e["m"]) for k, e in beacon._series.items()}, {1001: 2, 1002: 1})

    def test_two_runs_with_the_same_count_are_two_beats(self):
        cgnames.note("system.slice/informe.service", 5)
        cgnames.note("system.slice/informe.service", 6)
        a, b = ("out", 0, 5, C2, 443), ("out", 0, 6, C2, 443)
        beacon.ingest([(a, 3)], NOW)
        self.assertEqual(beacon.ingest([(a, 3)], NOW + 60), 0)
        self.assertEqual(beacon.ingest([(a, 3), (b, 3)], NOW + 120), 1)
        self.assertEqual(list(beacon._series[a]["c"]), [3, 3])


class Kin(unittest.TestCase):
    """Lo aprendido de una instancia vale para las de su plantilla."""

    def test_what_one_instance_does_is_no_news_in_another(self):
        known = beacon.Known([f"unit:uwsgi@1.service|{C2}|443", f"unit:web.service|{C2}|80", f"uid:www-data|{C2}|8443", 7])
        for who, port, want in (("unit:uwsgi@1.service", 443, True), ("unit:uwsgi@tienda.service", 443, True),
                                ("unit:uwsgi@2.service", 80, False), ("unit:celery@1.service", 443, False), ("unit:web.service", 80, True),
                                ("unit:otro.service", 443, False), ("unit:otro.service", 8443, False), ("session:ana", 8443, False),
                                ("unit:uwsgi@2.service", 8443, True)):                         # aprendido a nombre de su cuenta
            self.assertIs(known.has(who, "www-data", C2, port), want, (who, port))
        self.assertTrue(known.like(f"unit:uwsgi@9.service|{C2}|443"))
        self.assertFalse(known.like(f"unit:uwsgi@9.service|{C2}|8443"))
        self.assertIn(f"unit:web.service|{C2}|80", known)

    def test_the_instances_that_are_there_are_told_to_the_kernel(self):
        loads = []
        with mock.patch.object(netcover, "_nft_text", lambda t: loads.append(t) or len(t.splitlines()) == 1 and "ya-no" not in t):
            netcover._nested([])
            netcover._nested(["system.slice/system-a.slice"])
            self.assertEqual(loads, ['add element inet arx nested2 { "system.slice/system-a.slice" }\n'])
            loads.clear()
            netcover._nested(["system.slice/system-a.slice", "system.slice/ya-no.slice"])     # uno terminó: el otro se pone
            self.assertEqual([len(t.splitlines()) for t in loads], [2, 1, 1])
            loads.clear()
            netcover._nested(["system.slice/ya-no.slice"])                                     # sola, no se intenta dos veces
            self.assertEqual(len(loads), 1)


class ShortIntervals(unittest.TestCase):
    """Intervalos de 2 a 4 minutos: un latido, o llamadas al azar que solo lo parecen por ir en cubos de un minuto."""

    def passed(self, minutes, hours):
        r = beacon.tests({"m": array("I", minutes[-400:]), "c": array("H", [1] * min(400, len(minutes))), "b": array("f")},
                         hours * 60)
        return r["passed"] >= 2

    def test_random_calls_are_not_a_beat(self):
        """Las llamadas de una web a su pasarela de pago, una cada 1,5 a 3 minutos de media según los clientes."""
        for mean in (1.5, 2, 2.5, 3):
            seen = 0
            for seed in range(60):
                rng, out, t = random.Random(seed), set(), 0.0
                while (t := t + rng.expovariate(1 / mean)) < 8 * 60:
                    out.add(int(t))
                seen += self.passed(sorted(out), 8)
            self.assertLessEqual(seen, 1, mean)

    def test_a_beat_with_jitter_and_losses_still_is(self):
        for period in (2, 3):
            for jitter, loss in ((0, 0), (0.2, 0.1), (0.5, 0.05)):
                seen = 0
                for seed in range(40):
                    rng = random.Random(seed)
                    m = [x for x in jittered(period, jitter, 8, rng) if rng.random() >= loss]
                    seen += self.passed(m, 8)
                self.assertGreaterEqual(seen, 38, (period, jitter, loss))


class Names(unittest.TestCase):
    """El nombre de una dirección dura mientras se usa."""

    def setUp(self):
        reset(self)

    def test_a_name_resolved_once_lasts_while_it_is_used(self):
        dnstunnel._resolved["93.184.216.10"] = ("api.example", NOW)
        dnstunnel._resolved["93.184.216.11"] = ("old.example", NOW)
        for h in range(1, 60):
            beacon.ingest([(("out", 33, 7, "93.184.216.10", 443), h)], NOW + h * 3600)
        self.assertEqual(dnstunnel.domain_of("93.184.216.10", NOW + 59 * 3600), "api.example")
        self.assertIsNone(dnstunnel.domain_of("93.184.216.11", NOW + 59 * 3600))

    def test_an_expired_name_does_not_come_back(self):
        dnstunnel._resolved["93.184.216.10"] = ("api.example", NOW - 2 * DAY)
        dnstunnel.keep(["93.184.216.10"], NOW)
        self.assertIsNone(dnstunnel.domain_of("93.184.216.10", NOW))

    def test_what_the_boot_watcher_saw_is_kept_too(self):
        with mock.patch.object(dnstunnel, "_early", lambda fn, default: "boot.example"):
            dnstunnel.adopt("93.184.216.12", NOW)
        self.assertEqual(dnstunnel._resolved["93.184.216.12"], ("boot.example", NOW))


class Starts(unittest.TestCase):
    def test_the_oldest_process_of_the_service_and_its_children(self):
        proc, root = tempfile.mkdtemp(), tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, proc, True)
        self.addCleanup(shutil.rmtree, root, True)
        hz = os.sysconf("SC_CLK_TCK")
        with open(f"{proc}/stat", "w") as f:
            f.write("cpu 1 2 3\nbtime 1000\n")
        os.makedirs(f"{root}/{WEB}/worker")
        for rel, pids in (("", "11\n12\n"), ("/worker", "13\n")):
            with open(f"{root}/{WEB}{rel}/cgroup.procs", "w") as f:
                f.write(pids)
        for pid, start, exe in ((11, 500, "/usr/sbin/nginx"), (12, 900, "/usr/bin/curl"), (13, 300, "/usr/sbin/nginx")):
            os.makedirs(f"{proc}/{pid}")
            with open(f"{proc}/{pid}/stat", "w") as f:
                f.write(f"{pid} (a b) S " + " ".join(["0"] * 18) + f" {start * hz} 0 0\n")
            os.symlink(exe, f"{proc}/{pid}/exe")
        self.assertEqual(egress.oldest_start(WEB, proc=proc, root=root), 1300)
        self.assertEqual(egress.oldest_start(WEB, "/usr/bin/curl", proc=proc, root=root), 1900)
        self.assertIsNone(egress.oldest_start("system.slice/otro.service", proc=proc, root=root))


class TheWindow(unittest.TestCase):
    """Un servidor ya sellado que se actualiza: una semana para lo que ahora se empieza a mirar."""

    def setUp(self):
        reset(self)
        flowwatch._state["analyzed"] = beacon._state["analyzed"] = 0.0
        self.addCleanup(netcover._state.pop, "egress_window", None)

    def base(self, days: float | None) -> dict:
        now = time.time()
        meta = {"sealed": True, "sealed_at": iso(now - 90 * DAY), "cobred_since": iso(now - 30 * DAY)}
        if days is not None:
            meta["egress_since"] = iso(now - days * DAY)
        baseline.save({"meta": meta, "sets": {}})
        return baseline.load()

    def sweep(self, days):
        dnstunnel._resolved["93.184.216.10"] = ("svc.example", time.time())
        base = self.base(days)
        now = time.time()
        minute = int(now // 60)
        beacon._series[("out", 33, 7, "93.184.216.10", 443)] = {
            "m": array("I", range(minute - 420, minute, 5)), "c": array("H", [1] * 84), "b": array("f"), "last": 1}
        with mock.patch.object(netcover, "cgroup_path", lambda cg, now=None: WEB):
            return [f for f in netcover.sweep(base) if f["kind"] in ("beacon", "cobred_adopted")], baseline.load()

    def test_the_first_sweep_opens_it_and_what_services_do_is_learned(self):
        found, b = self.sweep(None)
        self.assertEqual(found, [])
        self.assertTrue(b["meta"]["egress_since"])
        self.assertEqual(list(b["sets"]["beacons"]), ["unit:nginx.service|svc.example|443"])
        self.assertEqual(b["meta"]["egress_adopted"], {"beacons": ["unit:nginx.service|svc.example|443"]})

    def test_after_it_what_is_new_is_said_and_what_it_learned_is_listed_once(self):
        found, _b = self.sweep(8)
        self.assertEqual([f["kind"] for f in found], ["beacon"])
        b = baseline.load()
        b["meta"].pop("egress_listed")                            # no había aprendido nada: nada que contar
        b["meta"]["egress_adopted"] = {"beacons": ["unit:x.service|y.example|443"]}
        baseline.save(b)
        (f,) = netcover._window_closed(b, False, "egress")
        self.assertIn("y.example", f["detail"])
        self.assertEqual(netcover._window_closed(baseline.load(), False, "egress"), [])

    def test_closing_the_upgrade_window_closes_both(self):
        self.base(0)
        self.assertTrue(baseline.egress_learning(baseline.load()))
        with mock.patch("builtins.print"):
            baseline.close_cobred_window("ana")
        self.assertFalse(baseline.egress_learning(baseline.load()))
        self.assertLess(baseline.load()["meta"]["images_since"], baseline._now())


if __name__ == "__main__":
    unittest.main()
