"""0.1.2 · cupos: el cupo de acciones automáticas es de cada actor (una cuenta, un servicio, un contenedor), nadie
gasta solo el techo total, y quien agota el suyo sigue contenido, en una sola contención que se deshace de una vez.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import signal  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.ai import corpus, decisions, fingerprint  # noqa: E402
from arx.modules import admins, containers, intrusion, privwatch, procsig, proctable, provenance, selfprotect  # noqa: E402
from arx.modules import response as r  # noqa: E402
from arx.modules.response import actors  # noqa: E402
import _fakeproc  # noqa: E402

NOW = datetime(2026, 12, 23, 18, 0, tzinfo=timezone.utc)
CID = "a" * 64
OPERATOR_INSIDE = actors._operator_inside


class Host:
    """Un host fingido: {pid: (nacimiento, uid, loginuid, cgroup, ejecutable)}."""

    def __init__(self):
        self.procs = {}

    def add(self, pid, uid, lu, cg, exe="/tmp/x"):
        self.procs[pid] = (1000 + pid, uid, lu, cg, exe)
        return pid

    def field(self, pid, i):
        return self.procs[pid][i] if pid in self.procs else None


@_fakeproc.isolated
class Base(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = d + "/s", d + "/c"
        self.fs = d + "/cg"
        os.makedirs(self.fs)
        self.host = h = Host()
        self.signals, self.records = [], []
        accounts = {0: "root", 33: "www-data", 1001: "bob", 1002: "alice", 1003: "ana", **{1100 + i: f"sitio{i}" for i in range(7)}}
        by_name = {v: k for k, v in accounts.items()}

        def getpwuid(uid):
            return mock.Mock(pw_name=accounts[uid], pw_uid=uid)

        def getpwnam(name):
            return mock.Mock(pw_name=name, pw_uid=by_name[name])

        def send(pid, sig, **ident):
            if pid not in h.procs or ident.get("birth") not in (None, h.field(pid, 0)):
                return False
            self.signals.append((pid, sig))
            return True

        def procs_of(cg):
            return [p for p, v in h.procs.items() if v[3] == cg]
        real_stat = os.stat

        def stat(path, *a, **k):   # en un servidor, estos ficheros son de root
            st = real_stat(path, *a, **k)
            return mock.Mock(st_uid=0) if str(path).endswith("/cgroup.freeze") else st
        for obj, name, value in (
                (os, "stat", stat),
                (procsig, "birth_of", lambda pid: h.field(pid, 0)),
                (procsig, "exe_of", lambda pid: h.field(pid, 4)),
                (r, "_status_uid", lambda pid: h.field(pid, 1)),
                (r, "_loginuid", lambda pid: h.field(pid, 2)),
                (r, "_cgroup_of", lambda pid: h.field(pid, 3)),
                (r, "_cgroup_procs", procs_of),
                (r, "_signal", send),
                (r, "_is_linux_root", lambda: True),
                (r, "_can_freeze", lambda: False),
                (r, "_can_confine", lambda: False),
                (r, "_in_container", lambda pid: "docker-" in str(h.field(pid, 3))),
                (proctable, "pids", lambda: list(h.procs)),
                (r, "_operator_inside", lambda uid: False),
                (r, "CGROUP_FS", self.fs),
                (r, "protected_daemon", lambda exe, pid=None: None),
                (r, "quarantine_file", lambda *a, **k: None),
                (r, "_packaged", lambda exe: False),
                (r, "record", self.records.append),
                (fingerprint, "content_hash", lambda path=None, pids=(): None),   # nada del /proc de quien la corre
                (containers, "of_process", lambda pid: containers.identify(str(h.field(pid, 3)))),
                (privwatch, "origin_of", lambda pid, proc=None, depth=16: None),
                (admins, "account_is_admin", lambda name, uid=None, **k: {"ana": True, "bob": False,
                                                                          "alice": False}.get(name)),
                (actors.pwd, "getpwuid", getpwuid), (actors.pwd, "getpwnam", getpwnam)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def slice(self, uid, unit="session-4.scope"):
        top = f"user.slice/user-{uid}.slice"
        for d in (top, f"{top}/{unit}", f"{top}/user@{uid}.service", f"{top}/user-runtime-dir@{uid}.service"):
            os.makedirs(f"{self.fs}/{d}", exist_ok=True)
            with open(f"{self.fs}/{d}/cgroup.freeze", "w") as f:
                f.write("0\n")
        return f"{top}/{unit}"

    def frozen(self, uid, unit="session-4.scope"):
        """¿Congelada la sesión? Donde systemd crea procesos (la porción y sus servicios), nunca."""
        top = f"{self.fs}/user.slice/user-{uid}.slice"
        for d in ("", f"/user@{uid}.service", f"/user-runtime-dir@{uid}.service"):
            with open(f"{top}{d}/cgroup.freeze") as f:
                self.assertEqual(f.read().strip(), "0", d)
        with open(f"{top}/{unit}/cgroup.freeze") as f:
            return f.read().strip() == "1"

    def program(self, pid, exe, kind="executables", sev="high", harm=("runs from a temporary directory",), **target):
        return {"kind": kind, "sev": sev, "detail": f"{exe}", "fp_key": f"{kind}|{exe}", "harm": list(harm),
                "provenance": {"verified": False}, "target": {"exe": exe, "pids": [pid], **target}}

    def handle(self, f, now=NOW):
        return r.handle(f, enforce=True, cfg={}, now=now)

    def noisy(self, uid, lu, cg, n, start=5000, now=NOW):
        """`n` programas distintos de una cuenta, cada uno con su proceso."""
        out = []
        for i in range(n):
            pid = self.host.add(start + i, uid, lu, cg, f"/tmp/p{start}-{i}")
            out.append(self.handle(self.program(pid, f"/tmp/p{start}-{i}"), now))
        return out


class WhoTheActorIs(Base):
    def key(self, pid, **t):
        return r.actor_key({"kind": "cryptominer", "target": {"exe": self.host.field(pid, 4), "pids": [pid], **t}})

    def test_everything_inside_the_slice_of_an_account_is_hers(self):
        base = "user.slice/user-1001.slice/"
        for i, cg in enumerate(("session-4.scope", "user@1001.service/app.slice/run-r3f.service",
                                f"user@1001.service/app.slice/docker-{CID}.scope", "session-9.scope/x.service")):
            self.assertEqual(self.key(self.host.add(100 + i, 1001, 1001, base + cg)), "user:bob")

    def test_changing_the_uid_does_not_change_who_logged_in(self):
        self.assertEqual(self.key(self.host.add(100, 1002, 1001, "system.slice/cron.service")), "user:bob")   # su, sudo
        self.assertEqual(self.key(self.host.add(101, 33, None, "system.slice/php8.4-fpm.service")), "user:www-data")
        self.assertEqual(self.key(self.host.add(102, 33, 33, "system.slice/cron.service")), "user:www-data")   # su cron

    def test_a_root_that_came_from_an_account_is_still_that_account(self):
        pid = self.host.add(100, 0, None, "system.slice/x.service")
        with mock.patch.object(privwatch, "origin_of", lambda p, proc=None, depth=16: "bob"):
            self.assertEqual(self.key(pid), "user:bob")

    def test_the_services_of_root_by_their_unit_and_new_instances_do_not_add_up(self):
        for i, (unit, want) in enumerate((("nginx.service", "unit:nginx.service"), ("run-r1.service", "unit:run-*"),
                                          ("run-r2.service", "unit:run-*"), ("app@1.service", "unit:app@.service"),
                                          ("app@2.service", "unit:app@.service"))):
            self.assertEqual(self.key(self.host.add(100 + i, 0, None, "system.slice/" + unit)), want)

    def test_a_container_is_one_actor(self):
        pid = self.host.add(100, 1000, None, f"system.slice/docker-{CID}.scope")
        self.assertEqual(self.key(pid), "container:" + CID[:12])

    def test_a_program_several_accounts_run_is_charged_to_who_put_it_there(self):
        a = self.host.add(100, 1001, 1001, "user.slice/user-1001.slice/session-4.scope")
        b = self.host.add(101, 1002, 1002, "user.slice/user-1002.slice/session-5.scope")
        who = r.actor_of({"kind": "cryptominer", "target": {"exe": "/tmp/x", "pids": [a, b]}})
        self.assertFalse(who["proven"])
        with mock.patch.object(actors.os, "lstat", lambda p: mock.Mock(st_uid=1002)):
            self.assertEqual(r.actor_key({"kind": "cryptominer", "target": {"exe": "/tmp/x", "pids": [a, b]}}),
                             "user:alice")

    def test_a_reused_pid_is_not_the_process_of_the_finding(self):
        pid = self.host.add(100, 1001, 1001, "user.slice/user-1001.slice/session-4.scope")
        f = {"kind": "cryptominer", "target": {"exe": "/tmp/x", "pids": [pid], "births": {str(pid): 7}, "user": "alice"}}
        self.assertEqual(r.actor_key(f), "user:alice")          # lo que apuntó el sensor
        self.assertFalse(r.actor_of(f)["proven"])


class TheQuotaIsOfWhoSpendsIt(Base):
    def test_what_one_spends_the_others_do_not_pay(self):
        cg = self.slice(1001)
        self.noisy(1001, 1001, cg, r.CLASS_LIMIT["proc"])
        other = self.host.add(900, 33, None, "system.slice/php8.4-fpm.service", "/tmp/m")
        o = self.handle(self.program(other, "/tmp/m", "cryptominer", "crit"))
        self.assertIsNotNone(o.get("revert"))
        self.assertNotIn("cupo", o["status"])
        self.assertIn((other, signal.SIGSTOP), self.signals)
        calm = self.host.add(901, 1002, 1002, self.slice(1002), "/tmp/a")
        self.assertIsNotNone(self.handle(self.program(calm, "/tmp/a")).get("revert"))
        self.assertFalse([b for b in r._load_blocks() if b.get("actor")])    # cada cosa con su contención, no en la suya

    def test_one_actor_never_fills_the_total(self):
        for i in range(r.MAX_TIER1_PER_HOUR * 3):
            r._note_action(NOW, finding={"kind": f"k{i % 9}", "target": {"user": "bob"}})
        self.assertFalse(r.breaker_tripped(NOW))
        for n in range(r.MAX_TIER1_PER_HOUR // r.ACTOR_TOTAL):
            for i in range(r.ACTOR_TOTAL):
                r._note_action(NOW, finding={"kind": f"k{i % 9}", "target": {"user": f"u{n}"}})
        self.assertTrue(r.breaker_tripped(NOW))

    def site(self, i, n=1, kind="cryptominer", **k):
        """`n` programas de la web de la cuenta i, cada una con su PHP."""
        out = []
        for j in range(n):
            exe = f"/home/sitio{i}/m{j}"
            pid = self.host.add(7000 + i * 100 + j, 1100 + i, None, "system.slice/php8.4-fpm.service", exe)
            out.append((pid, self.handle({**self.program(pid, exe, kind), **k})))
        return out

    def test_with_the_total_used_up_by_others_the_next_one_is_contained_too(self):
        """Una cuenta por sitio y seis a la vez: las cinco primeras llenan el techo del servidor."""
        for i in range(r.MAX_TIER1_PER_HOUR // r.ACTOR_TOTAL):
            self.assertTrue(all(o.get("revert") for _, o in self.site(i, r.ACTOR_TOTAL)))
        self.assertTrue(r.breaker_tripped(NOW))
        spent, blocks = len(r.recent_actions(NOW)), len(r._load_blocks())
        got = self.site(5, 3)
        self.assertTrue(all((p, signal.SIGSTOP) in self.signals and o.get("revert") for p, o in got), [o["status"] for _, o in got])
        self.assertIn("sitio5", got[0][1]["status"])
        self.assertEqual(len(r.recent_actions(NOW)), spent)                  # no es otra acción del techo
        (own,) = [b for b in r._load_blocks() if b.get("actor")]             # y es una sola contención, que se suelta de una vez
        self.assertEqual((len(r._load_blocks()), own["actor"], own["n"]), (blocks + 1, "user:sitio5", 3))
        self.assertTrue(r.undo(own["fp"], NOW)[0])
        self.assertEqual({p for p, s in self.signals if s == signal.SIGCONT}, {p for p, _ in got})

    def test_with_the_total_used_up_what_is_not_clear_only_observes(self):
        for i in range(r.MAX_TIER1_PER_HOUR // r.ACTOR_TOTAL):
            self.site(i, r.ACTOR_TOTAL)
        n, blocks = len(self.signals), len(r._load_blocks())
        for i, kind in ((5, "executables"), (6, "processes")):
            for _, o in self.site(i, 12, kind):
                self.assertIn("FRENO", o["status"])
                self.assertIsNone(o.get("revert"))
        self.assertEqual((self.signals[n:], len(r._load_blocks())), ([], blocks))

    def came_back(self, i):
        pid, first = self.site(i)[0]
        r._save_blocks([])
        st = r.load_findings()
        st[first["fp"]]["blocked_before"] = True
        r._save_findings(st)
        return pid

    def test_what_comes_back_is_an_action_of_the_hour(self):
        pid = self.came_back(5)
        spent = len(r.recent_actions(NOW))
        o = self.handle(self.program(pid, "/home/sitio5/m0", "cryptominer"))
        self.assertIsNotNone(o.get("revert"), o["status"])
        self.assertEqual(len(r.recent_actions(NOW)), spent + 1)

    def test_what_comes_back_with_the_total_used_up_is_contained_too(self):
        pid = self.came_back(5)
        for i in range(r.MAX_TIER1_PER_HOUR // r.ACTOR_TOTAL):
            self.site(i, r.ACTOR_TOTAL)
        n, spent = len(self.signals), len(r.recent_actions(NOW))
        o = self.handle(self.program(pid, "/home/sitio5/m0", "cryptominer"))
        self.assertIn((pid, signal.SIGSTOP), self.signals[n:])
        self.assertIsNotNone(o.get("revert"), o["status"])
        self.assertTrue(o.get("pending_id"))
        self.assertTrue([b for b in r._load_blocks() if b.get("actor") == "user:sitio5" and b.get("hold")])
        self.assertEqual(len(r.recent_actions(NOW)), spent)

    def test_past_its_quota_an_actor_is_still_contained(self):
        got = self.noisy(33, None, "system.slice/php8.4-fpm.service", r.CLASS_LIMIT["proc"] + 5)
        self.assertTrue(all(o.get("revert") for o in got), [o["status"] for o in got])
        stopped = {p for p, s in self.signals if s == signal.SIGSTOP}
        self.assertEqual(stopped, set(self.host.procs))
        self.assertIn("www-data", got[-1]["status"])

    def test_the_rest_goes_into_one_single_containment_undone_at_once(self):
        n = r.CLASS_LIMIT["proc"]
        got = self.noisy(33, None, "system.slice/php8.4-fpm.service", n + 6)
        blocks = r._load_blocks()
        mine = [b for b in blocks if b.get("actor")]
        self.assertEqual((len(blocks), len(mine), mine[0]["n"]), (n + 1, 1, 6))
        self.assertEqual(len(mine[0]["revert"]["pids"]), 6)
        ok, msg = r.undo(mine[0]["fp"], NOW)
        self.assertTrue(ok, msg)
        self.assertEqual({p for p, s in self.signals if s == signal.SIGCONT}, set(mine[0]["revert"]["pids"]))
        self.assertIn(mine[0]["fp"], got[-1]["status"])

    def test_what_is_already_in_it_is_not_contained_again(self):
        self.noisy(33, None, "system.slice/php8.4-fpm.service", r.CLASS_LIMIT["proc"] + 1)
        last = max(self.host.procs)
        n = len(self.signals)
        for minutes in (1, 90):   # también cuando el cupo ya se renovó
            with mock.patch.object(r, "_blocks_for_reading", lambda: [
                    {**b, "expires_at": None} for b in r._load_blocks()]):
                o = self.handle(self.program(last, self.host.field(last, 4)), NOW + timedelta(minutes=minutes))
            self.assertIn("junto con lo demás de la cuenta www-data", o["status"])
        self.assertEqual(len(self.signals), n)

    def test_releasing_it_releases_what_each_one_did(self):
        cg = "system.slice/php8.4-fpm.service"
        self.noisy(33, None, cg, r.CLASS_LIMIT["proc"] + 4)
        (b,) = [b for b in r._load_blocks() if b.get("actor")]
        names = ["/srv/uno", "/opt/dos", "/var/tres"]          # comportamientos distintos, en la misma contención
        pids = [self.host.add(800 + i, 33, None, cg, exe) for i, exe in enumerate(names)]
        fs = [self.program(p, exe, harm=(f"señal {exe}",)) for p, exe in zip(pids, names)]
        for f in fs:
            self.assertIsNotNone(self.handle(dict(f)).get("revert"))
        with mock.patch.object(corpus, "label_by_behavior") as label:
            self.assertTrue(r.undo(b["fp"], NOW)[0])
        n = len(self.signals)
        for f in fs:
            o = self.handle(dict(f), NOW + timedelta(minutes=2))
            self.assertIn("soltaste esto", o["status"])
        self.assertEqual(self.signals[n:], [])
        self.assertEqual(decisions.listed(), [])                # nada de eso lo has dado por normal
        label.assert_not_called()
        with mock.patch.object(decisions, "_now", lambda: datetime.now(timezone.utc) + timedelta(hours=25)):
            self.assertIsNotNone(self.handle(dict(fs[0]), NOW + timedelta(minutes=3)).get("revert"))    # dura un día

    def test_what_is_already_held_by_itself_is_not_put_in_twice(self):
        cg = "system.slice/php8.4-fpm.service"
        self.noisy(33, None, cg, r.CLASS_LIMIT["proc"] - 1)
        pid = self.host.add(800, 33, None, cg, "/srv/m")
        self.handle(self.program(pid, "/srv/m", "cryptominer"))
        (own,) = [b for b in r._load_blocks() if b["revert"]["pids"] == [pid]]
        f = self.program(pid, "/srv/m")                         # el mismo proceso, visto por otro sensor
        n = len(self.signals)
        self.assertIn(own["fp"], self.handle(dict(f))["status"])
        self.assertFalse([b for b in r._load_blocks() if b.get("actor")])
        self.assertEqual(self.signals[n:], [])
        self.assertTrue(r.undo(own["fp"], NOW)[0])
        self.assertIn("soltaste esto", self.handle(dict(f), NOW + timedelta(minutes=2))["status"])
        self.assertEqual([e["kind"] for e in decisions.listed()], ["cryptominer"])     # lo que nombraste, y solo eso

    def test_clear_signs_later_keep_it_past_its_time(self):
        cg = "system.slice/php8.4-fpm.service"
        self.noisy(33, None, cg, r.CLASS_LIMIT["proc"])
        pid = self.host.add(800, 33, None, cg, "/srv/m")
        self.handle(self.program(pid, "/srv/m"))
        self.assertFalse(any(b.get("hold") for b in r._load_blocks() if b.get("actor")))
        o = self.handle(self.program(pid, "/srv/m", "cryptominer"))
        self.assertIn("junto con lo demás", o["status"])
        self.assertTrue(all(b.get("hold") for b in r._load_blocks() if b.get("actor")))

    def test_an_unknown_origin_only_observes(self):
        for i in range(r.CLASS_LIMIT["proc"]):
            r._note_action(NOW, finding={"kind": "fileless_exec", "target": {"exe": f"/gone{i}"}})
        o = self.handle({"kind": "fileless_exec", "sev": "high", "detail": "x", "target": {"exe": "/gone", "pids": [4]}})
        self.assertIn("FRENO", o["status"])
        self.assertIsNone(o.get("revert"))

    def test_some_unknown_things_do_not_leave_the_others_unanswered(self):
        """Lo desconocido va por lo que se sepa de ello: agotar el cupo de una cosa no toca el de otra."""
        d = os.path.dirname(os.environ["ARX_STATE_DIR"])
        paths = [f"{d}/{n}" for n in ("uno", "dos")]
        for p in paths:
            open(p, "w").close()
        real = os.lstat

        def lstat(path, *a, **k):          # ficheros de root: su dueño no dice de quién son
            st = real(path, *a, **k)
            return mock.Mock(st_uid=0, st_dev=st.st_dev, st_ino=st.st_ino) if path in paths else st
        fs = [{"kind": "processes", "sev": "high", "target": {"exe": p}} for p in paths]
        with mock.patch.object(os, "lstat", lstat):
            for _ in range(r.CLASS_LIMIT["proc"]):
                r._note_action(NOW, finding={"kind": "processes", "target": {"exe": paths[0]}})
            self.assertEqual(r.brake_state(NOW, "high", dict(fs[0]))["quota"], "actor")
            self.assertIsNone(r.brake_state(NOW, "high", dict(fs[1])))
            self.assertIsNone(r.brake_state(NOW, "high", {"kind": "fileless_exec", "target": {}}))
            self.assertEqual({actors.actor_spender(dict(f)) for f in fs}, {"?"})     # el gasto de la IA, junto
        self.assertTrue(all(k.startswith("?") for k in (actors.actor_key({"kind": "x"}), actors.actor_key(None))))

    def test_all_the_unknown_together_has_a_limit_and_counts_as_one_for_the_server(self):
        for i in range(r.MAX_TIER1_PER_HOUR):
            self.assertIsNone(r.brake_state(NOW, "high", {"kind": "y", "target": {}}))
            r._note_action(NOW, finding={"kind": f"x{i}", "target": {}})
        st = r.brake_state(NOW, "high", {"kind": "y", "target": {}})
        self.assertEqual((st["quota"], st["n"]), ("unknown", r.MAX_TIER1_PER_HOUR))
        self.assertIsNone(r.brake_state(NOW, "crit", {"kind": "y", "target": {}}))
        self.assertIn("no se sabe de quién es", r.quota_text(st))
        self.assertIn("unknown", [q["quota"] for q in r.exhausted_quotas(NOW)])
        self.assertFalse(r.breaker_tripped(NOW))
        self.assertIsNone(r.brake_state(NOW, "high", {"kind": "processes", "target": {"user": "bob"}}))

    def test_what_is_contained_by_its_file_does_not_need_an_author(self):
        for i in range(r.CLASS_LIMIT["proc"] * 2):
            r._note_action(NOW, finding={"kind": "webshell_file", "target": {}})
        f = {"kind": "webshell_file", "sev": "crit", "detail": "x", "fp_key": "w|x", "target": {}}
        with mock.patch.object(actors.tier1, "_execute_tier1", return_value=("apartado", {"tool": "x"})) as act:
            o = self.handle(f)
        act.assert_called_once()
        self.assertIn("apartado", o["status"])

    def test_past_every_quota_it_is_still_said(self):
        for i in range(r.MAX_TIER1_PER_HOUR * 2):
            r._note_action(NOW, finding={"kind": f"x{i}", "target": {}})
        o = self.handle({"kind": "fileless_exec", "sev": "high", "detail": "algo", "target": {"exe": "/gone", "pids": [4]}})
        self.assertTrue(o["new"])
        self.assertEqual(o["sev"], "high")
        self.assertIn("FRENO", o["status"])

    def test_an_unknown_process_is_charged_to_who_started_it(self):
        bob = self.host.add(700, 1001, 1001, self.slice(1001), "/bin/bash")
        cron = self.host.add(701, 0, None, "system.slice/cron.service", "/usr/sbin/cron")
        def of(ppid, name="ppid", **t):
            return actors.actor_of({"kind": "fileless_exec", "target": {"exe": "/gone", name: ppid, **t}})
        born = self.host.field(bob, 0)
        for t in ({"start": born + 5}, {"start": born}, {"births": {"9": born + 5}}, {"start": born + 9, "births": {"9": born}}):
            a = of(bob, **t)
            self.assertEqual((a["key"], a["proven"], a["pids"]), ("user:bob", False, []))
            self.assertEqual(of(bob, "parent", **t)["key"], "user:bob")
        self.assertEqual(of(cron, start=born + 5)["key"], "?kind:fileless_exec")
        # el que hoy tiene ese número nació después, o no se sabe: no es quien lo lanzó
        for t in ({"start": born - 1}, {}, {"start": True}, {"start": born + 5, "births": {"9": born - 1}}, {"births": {"9": None}}):
            self.assertEqual(of(bob, **t)["key"], "?kind:fileless_exec", t)
        self.assertEqual(of(999, start=born + 5)["key"], "?kind:fileless_exec")
        with mock.patch.object(procsig, "birth_of", mock.Mock(side_effect=[None, born, born + 50])):     # el número cambió de dueño al mirarlo
            self.assertEqual(of(bob, start=born + 5, pid=8)["key"], "?kind:fileless_exec")

    def test_status_names_who_used_up_its_quota(self):
        self.noisy(33, None, "system.slice/php8.4-fpm.service", r.CLASS_LIMIT["proc"])
        (q,) = r.exhausted_quotas(NOW)
        self.assertEqual((q["quota"], q["actor"]), ("actor", "user:www-data"))
        self.assertIn("la cuenta www-data", r.quota_text(q))

    def test_the_same_unit_has_a_quota_for_each_kind_of_action(self):
        f = {"kind": "unexpected_exec", "target": {"unit": "app.service"}}
        for _ in range(r.PER_ORIGIN_LIMIT):
            r._note_action(NOW, finding=dict(f))
        self.assertTrue(r.breaker_tripped(NOW, "high", dict(f)))
        self.assertFalse(r.breaker_tripped(NOW, "high", {"kind": "sensitive_read", "target": {"unit": "app.service"}}))

    def test_ports_past_the_quota_stop_who_listens_only_with_signs_of_harm(self):
        for i in range(r.CLASS_LIMIT["port"]):
            r._note_action(NOW, finding={"kind": "listen_ports", "target": {"port": i, "user": "bob"}})
            r._note_action(NOW - timedelta(minutes=1), finding={"kind": "listen_ports",
                                                                "target": {"port": i, "unit": "ftp.service"}})
        bob = self.host.add(700, 1001, 1001, self.slice(1001), "/usr/bin/nc")
        ftp = self.host.add(701, 0, None, "system.slice/ftp.service", "/usr/sbin/ftpd")

        def port(pid, n):
            return self.handle({"kind": "listen_ports", "sev": "high", "detail": f"puerto {n}", "fp_key": f"p{n}",
                                "provenance": {"verified": False, "pids": [pid]},
                                "target": {"port": n, "proto": "tcp", "exposed": "all"}})
        self.assertIsNotNone(port(bob, 4444).get("revert"))
        self.assertIn((bob, signal.SIGSTOP), self.signals)
        self.assertIsNone(port(ftp, 4445).get("revert"))
        self.assertNotIn((ftp, signal.SIGSTOP), self.signals)


class TheWholeActor(Base):
    def attack(self, uid, lu, cg, exe="/tmp/m"):
        self.noisy(uid, lu, cg, r.CLASS_LIMIT["proc"])
        pid = self.host.add(900, uid, lu, cg, exe)
        return self.handle(self.program(pid, exe, "cryptominer"))

    def test_an_ordinary_account_with_clear_signs_is_frozen_whole_and_released_at_once(self):
        cg = self.slice(1001)
        o = self.attack(1001, 1001, cg)
        self.assertTrue(self.frozen(1001), o["status"])
        self.assertIn("todo congelado", o["status"])
        fp = next(b["fp"] for b in r._load_blocks() if b["revert"]["tool"] == "acct_freeze")
        ok, msg = r.undo(fp, NOW)
        self.assertTrue(ok, msg)
        self.assertFalse(self.frozen(1001))
        self.assertIn((900, signal.SIGCONT), self.signals)
        self.assertIn("reunía: /tmp/m.", msg)
        n = len(self.signals)
        o = self.handle(self.program(900, "/tmp/m", "cryptominer"), NOW + timedelta(minutes=1))    # lo mismo: lo soltaste tú
        self.assertIn("soltaste esto", o["status"])
        self.assertEqual((self.signals[n:], self.frozen(1001)), ([], False))
        self.host.add(901, 1001, 1001, cg, "/tmp/m2")
        self.handle(self.program(901, "/tmp/m2", "cryptominer"), NOW + timedelta(minutes=2))       # otra cosa: otra vez
        self.assertIn((901, signal.SIGSTOP), self.signals)
        self.assertTrue(self.frozen(1001))

    def test_something_new_next_to_what_you_released_freezes_it_again(self):
        a = {"type": "account", "key": "user:bob", "name": "bob", "uid": 1001, "proven": True, "pids": []}
        self.attack(1001, 1001, self.slice(1001))
        self.assertTrue(r.undo(r._actor_fp({"key": "user:bob"}), NOW)[0])
        old = self.program(900, "/tmp/m", "cryptominer")
        self.assertIn("ya soltaste", r._freeze_actor(a, [old], {}, NOW + timedelta(minutes=1)))
        self.assertFalse(self.frozen(1001))
        self.host.add(905, 1001, 1001, "user.slice/user-1001.slice/session-4.scope", "/tmp/otro")
        r._freeze_actor(a, [old, self.program(905, "/tmp/otro", "reverse_shell")], {}, NOW + timedelta(minutes=1))
        self.assertTrue(self.frozen(1001))

    def test_every_process_of_one_cause_is_released_with_it(self):
        cg = self.slice(1001)
        self.attack(1001, 1001, cg)
        self.host.add(906, 1001, 1001, cg, "/tmp/m")
        self.handle(self.program(906, "/tmp/m", "cryptominer"))                   # el mismo programa, otro proceso
        self.assertTrue(r.undo(r._actor_fp({"key": "user:bob"}), NOW)[0])
        for pid in (900, 906):
            self.assertIn("soltaste esto", self.handle(self.program(pid, "/tmp/m", "cryptominer"))["status"], pid)

    def test_a_new_process_of_the_same_program_is_not_what_you_released(self):
        cg = self.slice(1001)
        self.attack(1001, 1001, cg)
        self.assertTrue(r.undo(r._actor_fp({"key": "user:bob"}), NOW)[0])
        self.host.add(902, 1001, 1001, cg, "/tmp/m")
        o = self.handle(self.program(902, "/tmp/m", "cryptominer"), NOW + timedelta(minutes=1))
        self.assertIn((902, signal.SIGSTOP), self.signals)
        self.assertTrue(self.frozen(1001), o["status"])

    def test_the_same_thing_without_clear_signs_is_only_watched_in_any_process(self):
        cg = "system.slice/php8.4-fpm.service"
        self.noisy(33, None, cg, r.CLASS_LIMIT["proc"] + 4)
        (b,) = [b for b in r._load_blocks() if b.get("actor")]
        last = max(self.host.procs)
        same = self.host.field(last, 4)
        self.assertTrue(r.undo(b["fp"], NOW)[0])
        self.host.add(950, 33, None, cg, same)
        o = self.handle(self.program(950, same), NOW + timedelta(minutes=2))
        self.assertIn("soltaste esto", o["status"])
        self.assertNotIn((950, signal.SIGSTOP), self.signals)

    def test_what_is_worse_than_what_you_released_is_contained(self):
        self.attack(1001, 1001, self.slice(1001))
        r.undo(r._actor_fp({"key": "user:bob"}), NOW)
        o = self.handle(self.program(900, "/tmp/m", "cryptominer", "crit"), NOW + timedelta(minutes=1))
        self.assertIsNotNone(o.get("revert"))

    def test_while_it_is_frozen_the_other_causes_are_noted_too(self):
        cg = self.slice(1001)
        self.attack(1001, 1001, cg)
        self.host.add(903, 1001, 1001, cg, "/tmp/m3")
        self.handle(self.program(903, "/tmp/m3", "cryptominer"))
        r.undo(r._actor_fp({"key": "user:bob"}), NOW)
        for pid, exe in ((900, "/tmp/m"), (903, "/tmp/m3")):
            self.assertIn("soltaste esto", self.handle(self.program(pid, exe, "cryptominer"))["status"])
        self.assertFalse(self.frozen(1001))

    def test_only_what_you_name_is_released(self):
        """`arx undo` con la huella de un aviso: lo suyo, y nada más; la cuenta sigue congelada si había otra causa."""
        cg = self.slice(1001)
        one = self.attack(1001, 1001, cg)
        self.host.add(903, 1001, 1001, cg, "/tmp/m3")
        two = self.handle(self.program(903, "/tmp/m3", "cryptominer"))
        self.assertIn(f"solo esto: arx undo {two['fp']}", two["status"])
        (item,) = [i for i in r.undoable(NOW) if i.get("holds")]
        self.assertEqual({m["id"] for m in item["holds"]}, {one["fp"][:10], two["fp"][:10]})
        n = len(self.signals)
        ok, msg = r.undo(two["fp"], NOW)
        self.assertTrue(ok, msg)
        self.assertEqual(self.signals[n:], [(903, signal.SIGCONT)])
        self.assertIn("sigue con todo congelado", msg)
        self.assertTrue(self.frozen(1001))
        (held,) = [b for b in r._load_blocks() if b.get("actor") and b["revert"]["tool"] == "sigstop"]
        self.assertEqual((held["revert"]["pids"], list(held["revert"]["births"])), ([900], ["900"]))
        self.assertEqual([e["detail"] for e in decisions.listed()], ["/tmp/m3"])
        ok, msg = r.undo(one["fp"][:8], NOW)                       # y con la última causa, la cuenta
        self.assertTrue(ok, msg)
        self.assertNotIn("sigue con todo congelado", msg)
        self.assertFalse(self.frozen(1001))
        self.assertFalse([b for b in r._load_blocks() if b.get("actor")])
        self.assertEqual(r.undo(one["fp"], NOW)[0], False)

    def test_naming_the_only_cause_releases_the_rest_of_the_account(self):
        cg = self.slice(1001)
        job = self.host.add(62, 1001, 1001, "system.slice/cron.service", "/usr/bin/dash")
        o = self.attack(1001, 1001, cg)
        self.assertIn((job, signal.SIGSTOP), self.signals)
        self.assertTrue(r.undo(o["fp"], NOW)[0])
        self.assertIn((job, signal.SIGCONT), self.signals)
        self.assertFalse([b for b in r._load_blocks() if b.get("actor")])

    def test_what_two_share_stays_until_both_are_released(self):
        cg = self.slice(1001)
        one = self.attack(1001, 1001, cg)
        two = self.handle({**self.program(900, "/tmp/m", "reverse_shell", "crit"), "detail": "otra cosa"})
        self.assertIn("junto con lo demás", two["status"])
        n = len(self.signals)
        ok, msg = r.undo(two["fp"], NOW)
        self.assertTrue(ok, msg)
        self.assertIn("también parte de otra cosa", msg)
        self.assertEqual(self.signals[n:], [])
        self.assertTrue(r.undo(one["fp"], NOW)[0])
        self.assertIn((900, signal.SIGCONT), self.signals[n:])

    def test_a_short_or_ambiguous_reference_releases_nothing(self):
        o = self.attack(1001, 1001, self.slice(1001))
        n = len(self.signals)
        self.assertFalse(r.undo(o["fp"][:5], NOW)[0])
        with r.config.locked():
            blocks = r._load_blocks()
            for b in blocks:
                if b.get("actor"):
                    b["also"] = [{"bfp": "a", "fp": "abcdef11"}, {"bfp": "b", "fp": "abcdef22"}]
            r._save_blocks(blocks)
        self.assertIn("concreta", r.undo("abcdef", NOW)[1])
        self.assertEqual(self.signals[n:], [])

    def test_the_part_of_one_in_a_shared_cell_leaves_it_frozen(self):
        rv = {"tool": "sigstop", "exe": "/tmp/x", "pids": [1, 2, 3], "births": {"1": 11, "2": 12, "3": 13},
              "origins": {"1": "o/1", "2": "o/2"}, "frozen": ["c1", "c2"]}
        cells = {"c1": [1, 2], "c2": [3]}
        with mock.patch.object(actors.freezer, "_cell_procs", lambda c: cells.get(c, [])):
            go = actors._part_of(rv, {"procs": [[1, 11], [3, 99]]}, [{"procs": [[2, 12]]}])
        self.assertEqual((go["pids"], go["births"], go["origins"]), ([1], {"1": 11}, {"1": "o/1"}))
        self.assertEqual((go["frozen"], go["shared"]), (["c1"], ["c1"]))        # el 3 es ya otro proceso
        self.assertIsNone(actors._part_of(rv, {"procs": [[2, 12]]}, [{"procs": [[2, 12]]}]))

    def test_a_shared_cell_is_not_thawed_when_one_leaves(self):
        thawed = []
        with mock.patch.object(actors.freezer, "_ours_frozen_path", lambda c: True), \
                mock.patch.object(actors.freezer, "_freeze_cgroup", lambda c, on: thawed.append((c, on))), \
                mock.patch.object(actors.freezer, "_drop_cell", lambda c: None):
            actors.freezer._release_cells({"frozen": ["c1", "c2"], "shared": ["c1"]})
        self.assertEqual(thawed, [("c2", False)])

    def test_the_part_of_one_in_what_has_no_network(self):
        rv = {"tool": "confine", "scopes": [{"path": "a", "pid": 1}, {"path": "b", "pid": 2}], "units": [], "stopped": [1, 2],
              "frozen_cgroups": ["a", "b"], "templates": ["ssh"], "stopped_exes": {"1": "/x", "2": "/y"}}
        part = {"units": [], "scopes": ["a", "b"], "stopped": [1, 2], "frozen_cgroups": ["a", "b"]}
        go = actors._part_of(rv, {"part": part}, [{"part": {k: v[1:] for k, v in part.items()}}])
        self.assertEqual((go["scopes"], go["stopped"], go["frozen_cgroups"]), ([{"path": "a", "pid": 1}], [1], ["a"]))
        self.assertNotIn("templates", go)
        left = actors._without(rv, go)
        self.assertEqual((left["scopes"], left["stopped"], left["stopped_exes"]), ([{"path": "b", "pid": 2}], [2], {"2": "/y"}))
        self.assertIsNone(actors._part_of(rv, {"part": part}, [{"part": part}]))

    def test_unlocking_the_account_releases_it_and_keeps_the_flagged_processes(self):
        self.attack(1001, 1001, self.slice(1001))
        n = len(self.signals)
        self.assertIn("bob", r.thaw_account("bob"))
        self.assertFalse(self.frozen(1001))
        self.assertEqual(self.signals[n:], [])
        self.assertFalse([b for b in r._load_blocks() if b["revert"]["tool"] == "acct_freeze"])
        self.assertIsNone(r.thaw_account("bob"))
        self.assertFalse(self.frozen(1001))
        self.assertTrue(decisions.released_list())                  # y por lo mismo no se vuelve a congelar

    def test_unlocking_the_account_releases_what_was_stopped_only_to_freeze_it(self):
        manager = self.host.add(60, 1001, 1001, "user.slice/user-1001.slice/user@1001.service/init.scope", "/usr/lib/systemd/systemd")
        self.attack(1001, 1001, self.slice(1001))
        self.assertIn((manager, signal.SIGSTOP), self.signals)
        self.assertIn("bob", r.thaw_account("bob"))
        self.assertIn((manager, signal.SIGCONT), self.signals)
        self.assertNotIn((900, signal.SIGCONT), self.signals)

    def test_the_unlock_of_an_account_thaws_it(self):
        self.attack(1001, 1001, self.slice(1001))
        r.register_block({"kind": "login_users", "detail": "bob", "target": {"user": "bob"}},
                         {"tool": "usermod", "user": "bob"}, now=NOW)
        real = r._apply_revert
        with mock.patch.object(r, "_apply_revert", lambda rv: "hecho" if rv.get("tool") == "usermod" else real(rv)), \
                mock.patch.object(intrusion, "human_cleared", lambda user: None):
            self.assertEqual(r.unlock_account("bob"), "hecho")
        self.assertFalse(self.frozen(1001))

    def test_what_arx_froze_without_a_record_is_released_at_start(self):
        marks = {}
        self.slice(1001), self.slice(1002)
        with mock.patch.object(os, "setxattr", lambda p, k, v: marks.__setitem__(p, v), create=True), \
                mock.patch.object(os, "getxattr", lambda p, k: marks.get(p, b""), create=True), \
                mock.patch.object(os, "removexattr", lambda p, k: marks.pop(p, None), create=True):
            r._freeze_scope("user.slice/user-1001.slice/session-4.scope", 1001, True)
            with open(f"{self.fs}/user.slice/user-1002.slice/session-4.scope/cgroup.freeze", "w") as f:
                f.write("1")                                    # la congeló otro (systemctl freeze)
            with mock.patch.object(r, "_sweep_ufw", lambda: []), mock.patch.object(r, "_sweep_exfil", lambda: []):
                self.assertEqual([o["unit"] for o in r.sweep_orphans()], ["session-4.scope"])
            self.assertEqual((self.frozen(1001), self.frozen(1002)), (False, True))
            self.attack(1001, 1001, "user.slice/user-1001.slice/session-4.scope")
            self.assertEqual(r.sweep_frozen_accounts(), [])     # con registro, sigue
            self.assertTrue(self.frozen(1001))

    def test_what_is_in_a_frozen_session_is_contained_already_unless_it_does_harm(self):
        cg = self.slice(1001)
        self.attack(1001, 1001, cg)
        quiet, loud = self.host.add(910, 1001, 1001, cg, "/srv/q"), self.host.add(911, 1001, 1001, cg, "/srv/l")
        self.assertIn("junto con lo demás de la cuenta bob", self.handle(self.program(quiet, "/srv/q"))["status"])
        self.assertNotIn((quiet, signal.SIGSTOP), self.signals)
        self.handle(self.program(loud, "/srv/l", "cryptominer"))    # la sesión se suelta a su hora; él, no
        self.assertIn((loud, signal.SIGSTOP), self.signals)

    def test_it_thaws_on_its_own(self):
        self.attack(1001, 1001, self.slice(1001))
        r.expire_blocks(NOW + timedelta(minutes=61))
        self.assertFalse(self.frozen(1001))

    def test_programs_from_tmp_alone_do_not_freeze_an_account(self):
        cg = self.slice(1001)
        got = self.noisy(1001, 1001, cg, r.CLASS_LIMIT["proc"] + 4)
        self.assertFalse(self.frozen(1001))
        self.assertTrue(all(o.get("revert") for o in got))

    def test_what_is_never_frozen_whole(self):
        a = {"type": "account", "name": "bob", "uid": 1001, "proven": True, "pids": []}
        self.assertIsNone(r.why_not_whole(a, {}))
        self.assertIsNotNone(r.why_not_whole({**a, "proven": False}, {}))
        self.assertIsNotNone(r.why_not_whole({**a, "name": "ana", "uid": 1003}, {}))           # administra
        self.assertIsNotNone(r.why_not_whole({**a, "name": "nadie", "uid": 1009}, {}))         # no se sabe si administra
        self.assertIsNotNone(r.why_not_whole({**a, "name": "www-data", "uid": 33}, {}))        # una cuenta del sistema
        with mock.patch.object(admins, "account_is_admin", lambda *b, **k: False):
            self.assertIsNotNone(r.why_not_whole({**a, "name": "backup", "uid": 34}, {}))      # tampoco si no administra
            self.assertIsNotNone(r.why_not_whole({**a, "name": "svc", "uid": 999}, {}))
            self.assertIsNone(r.why_not_whole({**a, "name": "eva", "uid": 1000}, {}))
        self.assertIsNotNone(r.why_not_whole({**a, "type": "service_account"}, {}))            # un servicio con su cuenta
        self.assertIsNotNone(r.why_not_whole({**a, "type": "unit"}, {}))
        self.assertIsNotNone(r.why_not_whole(a, {"out_of_bounds": "bob"}))
        with mock.patch.object(r, "_operator_inside", lambda uid: True):
            self.assertIsNotNone(r.why_not_whole(a, {}))
        self.host.add(os.getpid(), 1001, 1001, "user.slice/user-1001.slice/session-4.scope")
        self.assertIsNotNone(r.why_not_whole(a, {}))                                           # Arx corre ahí

    def test_who_is_inside_the_slice_of_an_account(self):
        """Root, o quien administra (o no se sabe), con su propia entrada en esa porción: hay un operador dentro."""
        cg = self.slice(1001)
        for uid, lu, inside in ((1001, 1001, False), (1002, 1002, False), (0, 0, True), (1003, 1003, True),
                                (1009, 1009, True), (0, 1001, False), (0, None, False)):
            self.host.procs.clear()
            self.host.add(80, 1001, 1001, cg)
            self.host.add(81, uid, lu, cg, "/bin/bash")
            with mock.patch.object(actors, "_slice_pids", lambda u: [80, 81]), \
                    mock.patch.object(privwatch, "admin_session", lambda pid: False):
                self.assertEqual(OPERATOR_INSIDE(1001), inside, (uid, lu))
        with mock.patch.object(actors, "_slice_pids", lambda u: [80]), \
                mock.patch.object(privwatch, "admin_session", lambda pid: pid == 80):
            self.assertTrue(OPERATOR_INSIDE(1001))                       # se hizo root autenticándose

    def test_what_is_stopped_with_an_account_is_only_hers(self):
        """De lo que no está en una sesión: lo que entró con su cuenta y corre con ella. Nunca un demonio protegido, ni un
        servicio del sistema que corre con ese uid."""
        self.slice(1001)
        cron = "system.slice/cron.service"
        mine = self.host.add(60, 1001, 1001, cron, "/usr/bin/dash")
        self.host.add(61, 1001, None, "system.slice/app.service", "/srv/app")             # User=bob en su unidad
        self.host.add(62, 1001, 1002, cron, "/usr/bin/dash")                              # entró otra cuenta
        self.host.add(63, 1002, 1001, cron, "/usr/bin/dash")                              # corre con otra
        self.host.add(64, 1001, 1001, cron, "/usr/sbin/sshd")
        self.host.add(65, 1001, 1001, cron, "/usr/bin/arx")
        # con la cuenta y la sesión de ella no hay ningún servicio de Arx que esperar a comprobar
        other = self.host.add(66, 1001, 1001, "system.slice/arx.service", "/usr/bin/arx")
        with mock.patch.object(r, "protected_daemon", lambda exe, pid=None: "sshd" if pid == 64 else None), \
                mock.patch.object(r, "_is_own_process", lambda pid: pid == 65), \
                mock.patch.object(selfprotect, "maybe_arx", lambda pid: True):
            self.assertEqual(actors._rest_of(1001), [(mine, 1060), (other, 1066)])

    def test_what_counts_as_clear_signs(self):
        f = {"kind": "executables", "sev": "high", "target": {"exe": "/x"}}
        self.assertFalse(r.clear_harm(f))
        self.assertTrue(r.clear_harm({**f, "kind": "fileless_exec"}))            # inequívoco, aunque no se retenga
        self.assertFalse(r.clear_harm({**f, "kind": "fileless_exec", "sev": "med"}))
        with mock.patch.object(actors.policy, "_hold_worthy", lambda *a: False):
            self.assertTrue(r.clear_harm({**f, "kind": "attack_tool"}))
        with mock.patch.object(actors.policy, "unequivocal", lambda f: False):
            self.assertTrue(r.clear_harm({**f, "kind": "cryptominer"}))

    def test_with_one_process_still_running_it_is_not_contained_yet(self):
        cg = "system.slice/php8.4-fpm.service"
        a, b = self.host.add(60, 33, None, cg, "/srv/m"), self.host.add(61, 33, None, cg, "/srv/m")
        f = self.program(a, "/srv/m")
        f["target"]["pids"] = [a, b]
        for actor in ({}, {"actor": "user:www-data"}):
            for pids in ([a], [a, b]):
                block = {"fp": "x", "applied_at": NOW.isoformat(), "expires_at": None, **actor,
                         "revert": {"tool": "sigstop", "exe": "/srv/m", "pids": pids, "births": {"60": 1060, "61": 1061}}}
                r._save_blocks([block])
                own, whole = actors._held_alone(dict(f)), actors.actor_covering(dict(f), NOW)
                self.assertEqual((bool(own), bool(whole)), (not actor and len(pids) == 2, bool(actor) and len(pids) == 2))

    def test_a_service_account_keeps_its_service(self):
        cg = "system.slice/php8.4-fpm.service"
        master = self.host.add(50, 0, None, cg, "/usr/sbin/php-fpm8.4")
        worker = self.host.add(51, 33, None, cg, "/usr/sbin/php-fpm8.4")
        self.slice(33)
        o = self.attack(33, None, cg)
        self.assertIn((900, signal.SIGSTOP), self.signals)
        self.assertFalse({master, worker} & {p for p, _s in self.signals})
        self.assertFalse(self.frozen(33))
        self.assertIn("un servicio sigue en marcha", o["status"])

    def test_who_administers_keeps_the_session(self):
        o = self.attack(1003, 1003, self.slice(1003))
        self.assertFalse(self.frozen(1003))
        self.assertIn((900, signal.SIGSTOP), self.signals)
        self.assertIn("administra este servidor", o["status"])

    def test_sudo_to_another_account_never_reaches_that_account(self):
        self.slice(1002)
        self.attack(1002, 1001, self.slice(1001))          # bob, con el uid de alice
        self.assertTrue(self.frozen(1001))
        self.assertFalse(self.frozen(1002))

    def container(self, uid, init=0):
        cg = f"system.slice/docker-{CID}.scope"
        self.host.add(40, init, None, cg, "/init")
        frozen = []
        with mock.patch.object(r, "_freeze_container", lambda c, on: frozen.append((c, on)) or True):
            o = self.attack(uid, None, cg)
        return cg, frozen, o

    def test_a_container_is_frozen_whole_when_its_own_account_does_it(self):
        cg, frozen, _o = self.container(0)
        self.assertEqual(frozen, [(cg, True)])

    def test_a_container_is_not_frozen_for_an_account_that_does_not_run_it(self):
        _cg, frozen, _o = self.container(1000)
        self.assertEqual(frozen, [])
        self.assertIn((900, signal.SIGSTOP), self.signals)

    def test_only_a_session_of_that_account_can_be_frozen(self):
        """systemd (PID 1) crea procesos en la porción y en sus servicios y espera a que arranquen: ahí, nunca."""
        ok = self.slice(1001)
        self.assertTrue(r._freeze_scope(ok, 1001, True))
        top = "user.slice/user-1001.slice"
        for path, uid in ((ok, 1002), (top, 1001), (f"{top}/user@1001.service", 1001), ("../" + ok, 1001),
                          (f"{top}/user-runtime-dir@1001.service", 1001), ("system.slice/ssh.service", 1001),
                          (f"{top}/user@1001.service/session-1.scope", 1001), ("x.slice/" + ok, 1001),
                          (f"{top}/user@1001.service/app.slice", 1001)):
            self.assertFalse(r._freeze_scope(path, uid, True), path)

    def test_the_rest_of_the_account_goes_to_a_cell_and_comes_back_on_time(self):
        cg = self.slice(1001)
        top = "user.slice/user-1001.slice/user@1001.service/"
        mine = [self.host.add(60, 1001, 1001, top + "init.scope", "/usr/lib/systemd/systemd"),
                self.host.add(61, 1001, 1001, top + "app.slice/x.service", "/home/bob/x"),
                self.host.add(62, 1001, 1001, "system.slice/cron.service", "/usr/bin/dash")]
        other = [self.host.add(70, 1002, 1001, cg, "/bin/su"), self.host.add(71, 1002, 1002, self.slice(1002), "/bin/sh"),
                 self.host.add(72, 0, 1001, "system.slice/cron.service", "/usr/sbin/cron")]
        self.attack(1001, 1001, cg)
        stopped = {p for p, s in self.signals if s == signal.SIGSTOP}
        self.assertTrue(set(mine) <= stopped)
        self.assertFalse(set(other) & stopped)
        with mock.patch.object(r, "_still_held", lambda b: True):
            r.expire_blocks(NOW + timedelta(minutes=61))
        back = {p for p, s in self.signals if s == signal.SIGCONT}
        self.assertTrue(set(mine) <= back)
        self.assertNotIn(900, back)                         # lo señalado, retenido hasta que decidas

    def test_what_it_opens_later_joins_and_the_end_does_not_move(self):
        cg = self.slice(1001)
        self.attack(1001, 1001, cg)
        ends = {b["expires_at"] for b in r._load_blocks() if b.get("actor") and not b.get("hold")}
        later = self.slice(1001, "session-9.scope")
        job = self.host.add(950, 1001, 1001, "system.slice/cron.service", "/usr/bin/dash")
        self.assertEqual(r.extend_frozen_accounts(NOW + timedelta(minutes=5)), 1)
        self.assertTrue(self.frozen(1001, "session-9.scope"))
        self.assertIn((job, signal.SIGSTOP), self.signals)
        self.assertEqual({b["expires_at"] for b in r._load_blocks() if b["revert"]["tool"] == "acct_freeze"}, ends)
        self.assertEqual(r.extend_frozen_accounts(NOW + timedelta(minutes=6)), 0)
        r.expire_blocks(NOW + timedelta(minutes=61))
        self.assertFalse(self.frozen(1001, "session-9.scope") or self.frozen(1001))
        self.assertTrue(later)


    def test_what_you_released_is_listed_and_can_be_forgotten(self):
        import contextlib
        import io
        from arx.ai import cli, operator
        self.attack(1001, 1001, self.slice(1001))
        r.undo(r._actor_fp({"key": "user:bob"}), NOW)
        f = self.program(900, "/tmp/m", "cryptominer")
        f["bfp"] = r._bfp(f)
        self.assertTrue(operator._context(f, {}, None, {}).get("reverted"))      # la IA pregunta: tampoco actúa sola
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.decisions_cmd(None), 0)
        self.assertIn("la cuenta bob", out.getvalue())
        from arx import accounts
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.object(accounts, "governed", return_value=True), \
                mock.patch.object(accounts, "authorize", return_value=None) as ask:   # with accounts, one has to say so
            self.assertEqual(cli.decisions_cmd("0" * 16), 1)
            ask.assert_not_called()                                                 # nothing to forget: nothing asked
            self.assertEqual(cli.decisions_cmd(f["bfp"]), 1)
            ask.assert_called_once_with("decide", "ai decisions --forget")
        self.assertTrue(decisions.known(f["bfp"]))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.decisions_cmd(f["bfp"]), 0)
        self.assertIsNone(actors.released_by_you(dict(f)))
        self.assertFalse(decisions.forget(f["bfp"]))


class ItsSlice(unittest.TestCase):
    def test_the_sessions_of_an_account_and_what_hangs_from_them(self):
        top = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, top, True)
        for d, pid in (("user-1001.slice/session-3.scope", 80), ("user-1001.slice/user@1001.service/app.slice/x.service", 81),
                       ("user-1002.slice/session-4.scope", 82)):
            os.makedirs(os.path.join(top, "user.slice", d))
            with open(os.path.join(top, "user.slice", d, "cgroup.procs"), "w", encoding="ascii") as f:
                f.write(f"{pid}\n")
        with mock.patch.object(actors.freezer, "CGROUP_FS", top), mock.patch.object(provenance, "system_root", lambda: ""):
            self.assertEqual((actors._slice_pids(1001), actors._slice_pids(1003)), ([80, 81], []))


class Intrusions(Base):
    def test_the_same_account_again_does_not_take_the_place_of_the_others(self):
        d = {"contained": [{"at": NOW.isoformat(), "user": "www-data"}] * 5}
        self.assertFalse(intrusion._capped(d, "bob"))
        self.assertFalse(intrusion._capped(d, "www-data"))
        d["contained"] += [{"at": NOW.isoformat(), "user": u} for u in ("a", "b")]
        self.assertTrue(intrusion._capped(d, "bob"))
        self.assertFalse(intrusion._capped(d, "a"))
        self.assertTrue(intrusion._capped({"contained": [NOW.isoformat()] * intrusion.MAX_PER_HOUR}, "bob"))

    def test_past_the_cap_it_is_held_and_said_once_an_hour(self):
        cg = self.slice(1001)
        pid = self.host.add(900, 1001, 1001, cg, "/tmp/m")
        actor = {"signals": [{"finding": self.program(pid, "/tmp/m", "cryptominer", "crit")}]}
        for m in (0, 10):
            intrusion._over_cap("bob", actor, {}, True, NOW + timedelta(minutes=m))
        self.assertTrue(self.frozen(1001))
        self.assertIn((pid, signal.SIGSTOP), self.signals)
        said = [e for e in self.records if e.get("kind") == "intrusion_brake"]
        self.assertEqual(len(said), 1)
        self.assertIn("congelado", said[0]["result"])

    def test_the_same_intrusion_does_not_freeze_what_you_released_and_a_new_sign_does(self):
        cg = self.slice(1001)
        for signals in ([], [{"finding": self.program(self.host.add(900, 1001, 1001, cg, "/tmp/m"), "/tmp/m", "cryptominer")}]):
            for m in (0, 61):
                intrusion._over_cap("bob", {"signals": signals}, {}, True, NOW + timedelta(minutes=m))
                self.assertEqual(self.frozen(1001), m == 0, (signals, m))
                r.undo(r._actor_fp({"key": "user:bob"}), NOW)

    def test_observing_it_only_says_so(self):
        self.slice(1001)
        intrusion._over_cap("bob", {"signals": []}, {}, False, NOW)
        self.assertFalse(self.frozen(1001))


if __name__ == "__main__":
    unittest.main()
