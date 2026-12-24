"""0.1.2 · egreso: lo aprendido se vuelve a mirar (`secondlook`): contra las vacunas y la reputación, y un resumen al terminar."""
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import attack, baseline, dnstunnel, egress, egressbook, intel, netcover, profile, response  # noqa: E402
from arx.modules import secondlook, vaccines  # noqa: E402
from test_0112_limred_beacon import C2, NOW, reset  # noqa: E402

DAY = 86400
WEB, DB = "system.slice/nginx.service", "system.slice/db.service"
GOOD, SHADY = "93.184.216.34", "93.184.220.9"
GEN = "xkqzjvwptrbnm7.example"


class Case(unittest.TestCase):
    def setUp(self):
        reset(self)
        egressbook.reset()
        self.addCleanup(egressbook.reset)
        secondlook._state.update(at=None, again=None, vaccines=None)
        self.addCleanup(secondlook._state.update, {"at": None, "again": None, "vaccines": None})
        self.active, self.scores, self.asked = {"ips": {}, "nets": [], "sha": {}, "rules": []}, {}, []
        for p in (mock.patch.object(vaccines, "_active", lambda: self.active),
                  mock.patch.dict(vaccines._index, {"mtime": 1}),
                  mock.patch.object(intel, "settings", lambda *a: {"enabled": True, "daily_checks": 500}),
                  mock.patch.object(intel, "cached", lambda ip, now=None: {"score": self.scores[ip]} if ip in self.scores else None),
                  mock.patch.object(intel, "_enqueue", lambda job: self.asked.append(job[1]))):
            p.start()
            self.addCleanup(p.stop)
        self.sets: dict = {}
        self.meta: dict = {}

    def service(self, unit="nginx.service", status="watching", ips=None, **kw):
        ips = {GOOD: 1} if ips is None else ips
        return {"unit": unit, "status": status, "dest": {f"tcp|{profile._net_of(ip)}|443": {"n": 3, "ips": {ip: named}}
                                                         for ip, named in ips.items()}, **kw}

    def look(self, subjects, at=0.0):
        return secondlook.sweep({"meta": self.meta}, self.sets, NOW + at, subjects)


class Contrast(Case):
    def test_what_is_good_is_not_said(self):
        self.scores = {GOOD: 0}
        self.assertEqual(self.look({WEB: self.service()}), [])

    def test_a_learned_address_with_a_bad_reputation_is_said_once_and_stays(self):
        self.scores = {SHADY: 90, GOOD: intel.HIGH_SCORE - 1}
        subs = {WEB: self.service(ips={SHADY: 1, GOOD: 1})}
        with mock.patch.object(secondlook, "_forget", side_effect=AssertionError):
            (f,) = self.look(subs)
            self.assertEqual((f["kind"], f["sev"], f["item"]), ("learned_bad", "med", f"{WEB}|{SHADY}|443"))
            self.assertIn("nginx.service", f["detail"])
            self.assertIn("90/100", f["detail"])
            self.assertEqual(self.look(subs, at=DAY + 1), [])
        self.assertEqual(response.classify(f)["tier"], 0)
        self.assertEqual(attack.technique_ids("learned_bad"), ["T1071"])

    def test_one_in_a_vaccine_leaves_what_the_service_may_do(self):
        profile._save({"subjects": {WEB: self.service(ips={C2: 1, GOOD: 1}, enforced=True)}})
        pinned = []
        self.active["ips"] = {C2: "ARX-7"}
        with mock.patch.object(profile, "_pin", lambda path, s: pinned.append(path)):
            (f,) = self.look(None)
        self.assertEqual((f["sev"], f["target"]["vaccine"]), ("high", "ARX-7"))
        s = profile.load()["subjects"][WEB]
        self.assertEqual((s["excluded"], pinned), ([f"tcp|{profile._net_of(C2)}|443"], [WEB]))
        self.assertEqual({net for _p, net, _port in profile._allowed(s)}, {profile._net_of(GOOD)})
        self.assertEqual(self.look(None, at=DAY + 1), [])

    def test_the_regular_connections_of_an_account_too(self):
        item = f"session:ana|{C2}|443"
        baseline.save({"meta": {"sealed": True}, "sets": {"beacons": {item: 1, "session:ana|x.example|443": 1}}})
        self.sets, self.meta = {"beacons": {item: 1}}, {"egress_adopted": {"beacons": [item, "session:ana|otra|1"]}}
        self.active["ips"] = {C2: "ARX-7"}
        (f,) = self.look({})
        self.assertEqual((f["sev"], f["item"]), ("high", item))
        self.assertEqual(list(baseline.load()["sets"]["beacons"]), ["session:ana|x.example|443"])      # volverá a sonar solo

    def test_a_new_vaccine_does_not_wait_for_the_next_day(self):
        subs = {WEB: self.service(ips={SHADY: 1})}
        self.assertEqual(self.look(subs), [])
        self.active["ips"] = {SHADY: "ARX-8"}
        self.assertEqual(self.look(subs, at=60), [])                            # las mismas vacunas: nada que mirar
        with mock.patch.dict(vaccines._index, {"mtime": 2}), mock.patch.object(secondlook, "_forget", lambda bad: None):
            self.assertEqual(len(self.look(subs, at=120)), 1)

    def test_the_reputation_is_asked_for_and_read_later(self):
        subs = {WEB: self.service(ips={SHADY: 1})}
        self.assertEqual(self.look(subs), [])
        self.assertEqual(self.asked, [SHADY])
        self.scores = {SHADY: 100}
        self.assertEqual(self.look(subs, at=60), [])
        self.assertEqual(len(self.look(subs, at=secondlook.AGAIN_S + 1)), 1)
        self.assertEqual(self.asked, [SHADY])

    def test_what_is_asked_has_a_limit_and_needs_permission(self):
        many = {WEB: self.service(ips={f"93.184.{i}.7": 1 for i in range(200)})}
        self.look(many)
        self.assertEqual(len(self.asked), secondlook.ASK_MAX)
        self.asked.clear()
        with mock.patch.object(intel, "settings", lambda *a: {"enabled": False, "daily_checks": 500}):
            self.look(many, at=DAY + 1)
        self.assertEqual(self.asked, [])

    def test_what_someone_accepted_is_not_looked_at(self):
        self.scores = {SHADY: 100}
        subs = {WEB: self.service(ips={SHADY: 0})}
        subs[WEB]["dest"][f"tcp|{profile._net_of(SHADY)}|443"]["accepted"] = True
        self.assertEqual(self.look(subs), [])
        del subs[WEB]["dest"][f"tcp|{profile._net_of(SHADY)}|443"]["accepted"]
        self.sets = {secondlook.SET_KEY: {f"{WEB}|{SHADY}|443": 1}}
        self.assertEqual(self.look(subs, at=DAY + 1), [])


class Summary(Case):
    def test_when_the_learning_ends_what_is_worth_a_look_in_one_notice(self):
        subs = {WEB: self.service(ips={SHADY: 0, GOOD: 1}, domains=["api.example.com", GEN]),
                DB: self.service("db.service", status="observing", ips={C2: 0})}
        (f,) = self.look(subs)
        self.assertEqual((f["kind"], f["sev"]), ("learned_odd", "med"))
        self.assertEqual(f["item"].split(egress.SEP), [f"{WEB}|{SHADY}|443", f"{WEB}|{GEN}|dns"])
        self.assertIn(f"nginx.service → {SHADY}:443", f["detail"])
        self.assertEqual(self.look(subs, at=DAY + 1), [])                       # una vez
        subs[DB]["status"] = "watching"
        (g,) = self.look(subs, at=2 * DAY + 2)                                  # y lo de cada uno, al terminar
        self.assertEqual(g["item"], f"{DB}|{C2}|443")
        baseline.save({"meta": {"sealed": True}, "sets": {}})
        self.assertTrue(baseline.accept(f["set"], f["item"]))
        self.assertEqual(set(baseline.load()["sets"][secondlook.SET_KEY]), set(f["item"].split(egress.SEP)))

    def test_it_is_told_again_neither_after_a_restart(self):
        subs = {WEB: self.service(ips={SHADY: 0})}
        self.assertEqual(len(self.look(subs)), 1)
        egressbook.reset()
        secondlook._state.update(at=None)
        self.assertEqual(self.look(subs, at=60), [])

    def test_the_accounts_when_their_window_closes(self):
        items = [f"session:ana|{SHADY}|443", "session:ana|api.example.com|443", "session:ana|10.0.0.7|443"]
        self.sets = {"beacons": dict.fromkeys(items, 1)}
        self.meta = {"cobred_adopted": {"beacons": items}}
        self.assertEqual(self.look({}), [])                                     # aún abierta
        self.meta["cobred_listed"] = "2026-12-20T00:00:00+00:00"
        (f,) = self.look({}, at=DAY + 1)
        self.assertEqual(f["item"], items[0])

    def test_the_sweep_of_the_network_asks(self):
        with mock.patch.object(secondlook, "sweep", lambda *a: [{"kind": "learned_odd", "sev": "med"}]):
            self.assertIn({"kind": "learned_odd", "sev": "med"}, netcover.sweep({"meta": {"sealed": True}, "sets": {}}, now=NOW))


class Noting(Case):
    """La dirección se guarda al aprenderla, con lo que se sabe en ese momento de su nombre."""

    def note(self, d, ip, since=None, resolved=False, started=None, watched=True):
        with mock.patch.object(dnstunnel, "resolved", lambda ip, now=None: resolved), \
                mock.patch.object(egress, "oldest_start", lambda path, exe=None: started), \
                mock.patch.object(dnstunnel, "watched", lambda a, b, now=None: watched):
            secondlook.note(d, ip, WEB, since, NOW)
        return d["ips"].get(ip)

    def test_only_what_can_be_known(self):
        self.assertEqual(self.note({}, C2, resolved=True, started=NOW - 60), 1)
        self.assertEqual(self.note({}, C2, resolved=None, started=NOW - 60), 1)              # no se miraba el DNS
        self.assertEqual(self.note({}, C2, started=NOW - 60), 0)                             # se miraba desde que arrancó
        self.assertEqual(self.note({}, C2, started=NOW - 60, watched=False), 1)
        self.assertEqual(self.note({}, C2, started=NOW - 9 * DAY, since=NOW - 3600), 1)      # pudo resolverla antes de Arx
        self.assertEqual(self.note({}, C2, started=NOW - 9 * DAY, since=NOW - 3 * DAY), 0)   # nueva para uno ya observado

    def test_a_name_seen_once_is_enough_and_the_list_is_short(self):
        d: dict = {}
        self.assertEqual(self.note(d, C2, started=NOW - 60), 0)
        self.assertEqual(self.note(d, C2, resolved=True), 1)
        self.assertEqual(self.note(d, C2, started=NOW - 60), 1)
        for i in range(9):
            self.note(d, f"93.184.216.{i}", resolved=True)
        self.assertEqual(len(d["ips"]), secondlook.IPS_PER_DEST)


if __name__ == "__main__":
    unittest.main()
