"""Los canales de las cuentas en el gate (0.1.2): por cuál viene un intento lo decide el gate, cada canal lleva su cuenta de
fallos y los que no reconoce comparten una.

Con el gate de mentira de _cuentas_fake: nada de esto toca el núcleo ni systemd.
"""
import ipaddress
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import CLI, GUARD, KEY, _Accounts, _Gate  # noqa: E402
import _fakeproc  # noqa: E402

from arx import accounts, config, throttle, tpmseal  # noqa: E402
from arx.modules import canaryops, netguard, remote, selfprotect  # noqa: E402

DEV, OTHER = "0a1b2c3d", "11223344"
RELAY = 3333


def _bad(good: str) -> str:
    return "000000" if good != "000000" else "111111"


@_fakeproc.isolated
class TheGateDecidesTheChannel(_Gate):
    def setUp(self):
        super().setUp()
        self.enrol(DEV, "mperez")
        self.enrol(OTHER, "ana")
        self.assertTrue(accounts.bind_channel("telegram", "luis")[0])
        self.assertTrue(accounts.bind_channel("console", "luis")[0])
        self.start()

    def by_code(self, name, perm, channel, code=None):
        return self.ask({"op": "code", "account": name, "code": code or self.code(name), "perm": perm,
                         "channel": channel, "action": "nada"})

    def channel(self, said, name="mperez", pid=CLI):
        return self.k._channel({"channel": said, "account": name}, pid)

    def fails(self, name="mperez"):
        return self.k.auth["fails"].get(name) or {}

    def test_the_terminal_is_local(self):
        self.assertEqual(self.channel(None), "local")
        self.assertEqual(self.channel("local"), "local")
        self.assertEqual(self.channel("local", pid=GUARD), "local")

    def test_telegram_and_the_console_speak_through_the_guardian(self):
        for c in ("telegram", "console"):
            self.assertEqual(self.channel(c, "luis", GUARD), c)
            self.assertEqual(self.channel(c, "luis"), accounts.UNKNOWN)
            with self.as_guardian():
                r = self.by_code("luis", "decide", c)
            self.assertTrue(r["ok"], (c, r))
            self.assertEqual(self.k.grants[r["grant"]]["channel"], c)

    def test_a_device_speaks_through_its_own_command_and_for_its_account(self):
        said = "remote:" + DEV
        self.assertEqual(self.channel(said), accounts.UNKNOWN)          # otra orden de la terminal
        with self.serving(DEV):
            self.assertEqual(self.channel(said), said)
            self.assertEqual(self.channel(said, "ana"), accounts.UNKNOWN)
            self.assertEqual(self.channel("remote:" + OTHER, "ana"), accounts.UNKNOWN)   # atiende a otro equipo
            self.assertTrue(self.by_code("mperez", "operate", said)["ok"])
        self.assertEqual(self.channel(said, pid=GUARD), said)           # lo programado, en el guardián

    def test_only_devices_of_the_list_the_gate_holds(self):
        new = "deadbeef"
        self.enrol(new, "mperez")                                       # en el disco, sin pasar por el gate
        with self.serving(new):
            r = self.by_code("mperez", "operate", "remote:" + new)
        self.assertEqual((r["ok"], r["why"], r["channel"]), (False, "channel", accounts.UNKNOWN))
        self.assertNotIn("grant", r)
        self.k.files["remote"]["devices"][new] = {"account": "mperez", "disabled": True}
        with self.serving(new):
            self.assertEqual(self.channel("remote:" + new), accounts.UNKNOWN)            # desactivado
            self.k.files["remote"]["devices"][new]["disabled"] = False
            self.assertEqual(self.channel("remote:" + new), "remote:" + new)

    def test_a_server_without_devices(self):
        for held in (None, {}, {"devices": None}, {"too_large": 1 << 24}):
            self.k.files["remote"] = held
            with self.serving(DEV):
                self.assertEqual(self.channel("remote:" + DEV), accounts.UNKNOWN, held)

    def test_the_command_is_recognised_whole(self):
        def argv(*a):
            return mock.patch.object(selfprotect, "_arx_argv", lambda pid: list(a))
        with argv("python3", "/usr/lib/arx/arx.pyz", "remote", "serve", "--device", DEV):
            self.assertTrue(selfprotect._serves_device(CLI, DEV))
            self.assertFalse(selfprotect._serves_device(CLI, OTHER))
            self.assertFalse(selfprotect._serves_device(None, DEV))
        for other in (("python3", "arx", "remote", "serve", "--device"), ("python3", "arx", "status", DEV), ()):
            with argv(*other):
                self.assertFalse(selfprotect._serves_device(CLI, DEV), other)
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: None):
            self.assertFalse(selfprotect._serves_device(CLI, DEV))

    def test_the_channels_it_does_not_know_share_one_count_with_the_limit(self):
        whys = [self.by_code("mperez", "operate", f"remote:{i:08x}", "000000")["why"] for i in range(40)]
        self.assertEqual(whys[:throttle.FREE + 1], ["channel"] * (throttle.FREE + 1))
        self.assertEqual(set(whys[throttle.FREE + 1:]), {"locked"})
        self.assertEqual(set(self.fails()), {accounts.UNKNOWN})
        full = [self.ask({"op": "authorize", "account": "ana", "perm": "decide", "key": KEY, "code": "000000",
                          "channel": f"x{i}"})["why"] for i in range(8)]
        self.assertEqual(full, ["denied"] * (throttle.FREE + 1) + ["locked"] * (7 - throttle.FREE))

    def test_it_closes_after_a_hundred_and_says_so_once(self):
        for _ in range(throttle.WINDOW_MAX + 5):
            self.by_code("mperez", "operate", "remote:ffffffff", "000000")
            self.now += throttle.CAP_S + 1
        r = self.by_code("mperez", "operate", "remote:eeeeeeee", "000000")
        self.assertEqual(r["why"], "closed")
        self.assertEqual(self.events().count("self_channel_closed"), 1)
        got = selfprotect.findings([e for e in self.k.events if e["action"] == "self_channel_closed"])
        self.assertEqual([(f["sev"], f["kind"]) for f in got], [("crit", "self_tamper")])
        self.assertIn("no reconoce", got[0]["detail"])

    def test_with_that_one_closed_the_others_go_on(self):
        for name in ("mperez", "luis"):
            self.k.auth["fails"].setdefault(name, {})[accounts.UNKNOWN] = {
                "streak": 60, "until": self.now + 600, "days": {throttle._day(self.now): throttle.WINDOW_MAX}}
        self.assertEqual(self.by_code("mperez", "operate", "remote:ffffffff")["why"], "closed")
        self.assertEqual(self.login("mperez", KEY), "mperez")                              # la terminal
        with self.serving(DEV):
            self.assertTrue(self.by_code("mperez", "operate", "remote:" + DEV)["ok"])      # su equipo
        with self.as_guardian():
            self.assertTrue(self.by_code("luis", "decide", "telegram")["ok"])
            self.assertTrue(self.by_code("luis", "decide", "console")["ok"])
        self.assertEqual(self.by_code("mperez", "operate", "remote:ffffffff")["why"], "closed", "y sigue cerrado")

    def test_a_code_alone_through_one_of_them_is_not_checked(self):
        """Ni gasta el código ni dice si era bueno."""
        code = self.code("mperez")
        r = self.by_code("mperez", "operate", "telegram", code)
        bad = self.by_code("mperez", "operate", "telegram", _bad(code))
        self.assertEqual((r["why"], bad["why"]), ("channel", "channel"))
        with self.serving(DEV):
            self.assertTrue(self.by_code("mperez", "operate", "remote:" + DEV, code)["ok"])

    def test_what_is_said_about_it(self):
        self.by_code("mperez", "operate", "telegram")
        self.by_code("mperez", "operate", "Otra Cosa\n")
        evs = [e for e in self.k.events if e["action"] == "self_auth_refused"]
        self.assertEqual([e["said"] for e in evs], ["telegram", "?"])
        got = selfprotect.findings(evs)
        self.assertEqual({f["sev"] for f in got}, {"high"})
        self.assertIn("telegram", got[0]["detail"])
        text = accounts._gate_why("mperez", "remote:" + DEV, {"ok": False, "why": "channel"})
        self.assertIn("arx remote status", text)
        closed = accounts._gate_why("mperez", "remote:" + DEV,
                                    {"why": "closed", "wait": 60, "channel": accounts.UNKNOWN})
        self.assertIn(f"reopen mperez {accounts.UNKNOWN}", closed)

    def test_a_guardian_just_started_is_asked_about_again(self):
        asked = []
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "is_service_now", lambda pid: asked.append(pid) or True):
            self.assertEqual(self.channel("telegram", "luis", 777), "telegram")
        self.assertEqual(asked, [777])

    def test_reopen_reaches_it(self):
        self.k.auth["fails"].setdefault("mperez", {})[accounts.UNKNOWN] = {
            "streak": 9, "until": self.now + 600, "days": {throttle._day(self.now): throttle.WINDOW_MAX}}
        self.assertEqual(self.login("mperez", KEY, "accounts", "account reopen"), "mperez")
        ok, why = accounts.reopen("mperez", accounts.UNKNOWN)
        self.assertTrue(ok, why)
        self.assertNotIn(accounts.UNKNOWN, self.fails())


@_fakeproc.isolated
class TheCountsOfBefore(_Gate):
    """Lo que ya hay en el estado del gate al arrancar esta versión."""

    def state(self, box):
        config.write_json(config.state_dir() / accounts.GATE_STATE,
                          {"governs": True, "counters": {}, "fails": {"mperez": box}, "sk_counters": {}})

    def test_the_channels_of_the_account_keep_theirs_and_the_rest_go_to_one(self):
        day = throttle._day(self.now)
        self.enrol(DEV, "mperez")
        self.enrol(OTHER, "mperez", disabled=True)
        mine = {"local": {"streak": 6, "until": self.now + 90, "days": {day: 6}},
                "telegram": {"streak": 1, "until": 0, "days": {day: 12}},
                "remote:" + DEV: {"streak": 5, "until": self.now + 60, "days": {day: 99}},
                "remote:" + OTHER: {"streak": 2, "until": 0, "days": {day: 2}}}
        rest = {f"remote:{i:08x}": {"streak": 1, "until": 0, "days": {day: 1}} for i in range(300)}
        rest["x"] = {"streak": 7, "until": self.now + 200, "days": {day: 7}}
        rest["y"] = "?"
        self.state({**mine, **rest})
        k = self.start()
        got = k.auth["fails"]["mperez"]
        self.assertEqual(set(got), set(mine) | {accounts.UNKNOWN})
        for c, e in mine.items():
            self.assertEqual(got[c]["days"], e["days"], c)
            self.assertEqual(got[c]["streak"], e["streak"], c)
            self.assertGreaterEqual(got[c]["until"], e["until"], c)
        self.assertEqual(got[accounts.UNKNOWN]["days"], {day: throttle.WINDOW_MAX})
        self.assertEqual(got[accounts.UNKNOWN]["streak"], 7)
        saved = config.read_json(config.state_dir() / accounts.GATE_STATE, {})
        self.assertEqual(set(saved["fails"]["mperez"]), set(got), "y así queda escrito")

    def test_without_knowing_the_devices_they_wait(self):
        """Con el estado sin comprobar no se sabe qué equipos hay: los contadores se quedan hasta comprobarlo."""
        day = throttle._day(self.now)
        self.enrol(DEV, "mperez")
        k = self.start()
        held = k.files["remote"]
        mine = {"remote:" + DEV: {"streak": 5, "until": 0, "days": {day: 9}},
                "otro": {"streak": 1, "until": 0, "days": {day: 1}}}
        k.auth["fails"]["mperez"] = {c: dict(e) for c, e in mine.items()}
        k.files["remote"] = selfprotect.UNKNOWN
        self.assertFalse(k._tidy_fails())
        self.assertEqual(k.auth["fails"]["mperez"], mine)
        self.assertEqual(k._channel({"channel": "remote:" + DEV, "account": "mperez"}, GUARD), accounts.UNKNOWN)

        def checked(verdict, d, now):
            k.files["remote"] = held
        k._auth_recheck = {"x": 1}
        k._auth_recheck_at = 0.0
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("ok", {})), \
                mock.patch.object(k, "_after_waiting", checked):
            k._recheck_auth()
        self.assertEqual(k.auth["fails"]["mperez"]["remote:" + DEV]["days"], {day: 9})
        self.assertEqual(set(k.auth["fails"]["mperez"]), {"remote:" + DEV, accounts.UNKNOWN})

    def test_with_nothing_to_tidy_nothing_changes(self):
        day = throttle._day(self.now)
        state = {"fails": {"mperez": {"local": {"streak": 1, "until": 0, "days": {day: 1}}}, "ana": None}}
        self.assertFalse(accounts.tidy_fails(state, lambda n: {"telegram"}, self.now))
        self.assertEqual(state["fails"]["mperez"]["local"]["days"], {day: 1})

    def test_the_relay_brings_them_however_many_there_are(self):
        """El traspaso del conjunto lleva los contadores de las cuentas: cabe entero si quien lo manda es el relevo."""
        from arx.modules import bpflsm
        self.start()
        self.pid = RELAY
        req = {"op": "names", "auth": {"fails": {"mperez": {f"remote:{i:08x}": {"streak": 1} for i in range(1000)}}}}
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-7", "/sys/fs/bpf/arx-sec-8"]), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: (pid, path) == (RELAY,
                                                                                               "/sys/fs/bpf/arx-sec-8")):
            self.assertEqual((self.ask(req) or {}).get("names"), ["ana", "luis", "mperez"])
            self.pid = CLI
            self.assertNotIn("names", self.ask(req) or {})

    def test_what_the_relay_brings_is_tidied_too(self):
        self.enrol(DEV, "mperez")
        k = self.start()
        day = throttle._day(self.now)
        e = {"streak": 1, "until": 0, "days": {day: 1}}
        k._merge_auth({"fails": {"mperez": {"remote:" + DEV: e, "otro": e}}})
        self.assertEqual(set(k.auth["fails"]["mperez"]), {"remote:" + DEV, accounts.UNKNOWN})


class TheCounts(_Accounts):
    def test_the_shape_of_a_channel(self):
        for c in ("local", "telegram", "console", "remote:" + DEV):
            self.assertEqual(accounts.channel_of(c), c)
        self.assertEqual(accounts.channel_of(None), "local")
        for c in ("remote:zz", "remote:" + DEV + "0", "telegram ", "x", 7, accounts.UNKNOWN, "remote:" + DEV + "\n"):
            self.assertEqual(accounts.channel_of(c), accounts.UNKNOWN, c)

    def test_an_account_has_a_limit_of_counts(self):
        now = 1_800_000_000.0
        day = throttle._day(now)
        box = {f"remote:{i:08x}": {"streak": 1, "until": 0, "days": {day: 1}} for i in range(accounts.FAILS_MAX)}
        e = accounts._fails_entry(box, "remote:" + DEV, now)
        e["streak"] = 1
        self.assertIs(box[accounts.UNKNOWN], e)
        self.assertNotIn("remote:" + DEV, box)
        self.assertEqual(len(box), accounts.FAILS_MAX + 1)
        idle = "remote:00000005"
        box.pop(accounts.UNKNOWN)
        box[idle] = {"streak": 0, "until": 0, "days": {}}
        self.assertIs(accounts._fails_entry(box, "remote:" + DEV, now), box["remote:" + DEV])
        self.assertNotIn(idle, box)
        waiting = {"streak": 5, "until": now + 60, "days": {}}
        box["remote:00000006"] = waiting
        self.assertIs(accounts._fails_entry(box, "remote:00000006", now), waiting)
        accounts._fails_entry(box, "remote:" + OTHER, now)["streak"] = 1            # al hacer sitio, el que espera se queda
        self.assertIs(box["remote:00000006"], waiting)

    def test_joining_two_counts(self):
        now = 1_800_000_000.0
        day, before = throttle._day(now), throttle._day(now - throttle.DAY_S)
        old = throttle._day(now - 40 * throttle.DAY_S)
        a = {"streak": 2, "until": now + 5, "days": {day: 60, old: 9}}
        throttle.join(a, {"streak": 8, "until": now + 10 ** 6, "days": {day: 70, before: 3}}, now)
        self.assertEqual(a["days"], {day: throttle.WINDOW_MAX, before: 3})
        self.assertEqual((a["streak"], a["until"]), (8, now + throttle.CAP_S))
        throttle.join(a, {"streak": "?", "until": None, "days": "?"}, now)
        self.assertEqual((a["streak"], a["until"]), (8, now + throttle.CAP_S))


@_fakeproc.isolated
class RemoteFromEndToEnd(_Gate):
    """`arx remote serve` con el gate: lo de operación, con el código de la cuenta del equipo."""

    def test_an_enrolled_device_gets_its_command_done(self):
        self.enrol(DEV, "mperez")
        self.start()
        dev = remote.load()["devices"][DEV]
        ran = []
        with self.serving(DEV), mock.patch.object(remote, "_run_cli", lambda argv, word: ran.append(argv) or 0), \
                mock.patch.object(remote, "_notify", lambda *a, **k: None), \
                mock.patch.object(remote, "_record", lambda *a, **k: None), \
                mock.patch.object(remote, "classify", lambda argv: (remote.OPERATE, "x")), \
                mock.patch.object(remote, "perm_for", lambda *a: "operate"), \
                mock.patch("builtins.print"):
            rc = remote.handle(["mode", "protect"], dev, DEV, "203.0.113.9", {}, code=self.code("mperez"), nets=[])
        self.assertEqual((rc, ran), (0, [["mode", "protect"]]))

    def test_a_trusted_one_opens_the_window(self):
        """protect unlock: la clave y el código de la cuenta, una vez, y la orden abre con ese pase sin preguntar más."""
        import contextlib
        import io
        self.enrol(DEV, "mperez", trusted=True)
        self.start()
        dev = remote.load()["devices"][DEV]
        nets = [ipaddress.ip_network("192.0.2.0/24")]
        out = io.StringIO()
        with self.serving(DEV), mock.patch.object(remote, "_notify", lambda *a, **k: None), \
                mock.patch.object(remote, "_record", lambda *a, **k: None), \
                mock.patch.object(selfprotect, "ask_relaying", self.ask), \
                mock.patch.object(canaryops, "mark_cli", lambda: None), \
                mock.patch.object(netguard, "install", lambda: None), contextlib.redirect_stdout(out):
            rc = remote.handle(["protect", "unlock"], dev, DEV, "192.0.2.7", {}, code=self.code("mperez"), nets=nets,
                               stdin=io.StringIO(KEY + "\n"))
        self.assertGreater(self.k.unlocked_until, 0, out.getvalue())
        self.assertEqual(rc, 0, out.getvalue())
        self.assertEqual([e["account"] for e in self.k.events if e["action"] == "self_unlock"], ["mperez"])


if __name__ == "__main__":
    unittest.main()
