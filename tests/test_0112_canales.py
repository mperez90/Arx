"""Los canales de las cuentas en el gate (0.1.2): por cuál viene un intento lo decide el gate, cada canal lleva su cuenta de
fallos y los que no reconoce comparten una.

Con el gate de mentira de _cuentas_fake: nada de esto toca el núcleo ni systemd.
"""
import contextlib
import ipaddress
import os
import sys
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _cuentas_fake import CLI, GUARD, KEY, T0, _Accounts, _Gate  # noqa: E402
import _fakeproc  # noqa: E402

from arx import accounts, config, throttle, tpmseal  # noqa: E402
from arx.modules import canaryops, netguard, procid, remote, selfprotect  # noqa: E402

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
            return mock.patch.multiple(selfprotect, _arx_argv=lambda pid: list(a), _in_remote_session=lambda pid: True)
        with argv("python3", "/usr/lib/arx/arx.pyz", "remote", "serve", "--device", DEV):
            self.assertTrue(selfprotect._serves_device(CLI, DEV))
            self.assertFalse(selfprotect._serves_device(CLI, OTHER))
            self.assertFalse(selfprotect._serves_device(None, DEV))
        for other in (("python3", "arx", "remote", "serve", "--device"), ("python3", "arx", "status", DEV), (),
                      ("python3", "arx", "status", "--device", DEV), ("python3", "arx", "serve", "--device", DEV)):
            with argv(*other):
                self.assertFalse(selfprotect._serves_device(CLI, DEV), other)
        with mock.patch.object(selfprotect, "_arx_argv", lambda pid: None):
            self.assertFalse(selfprotect._serves_device(CLI, DEV))
        with argv("python3", "/usr/lib/arx/arx.pyz", "remote", "serve", "--device", DEV), \
                mock.patch.object(selfprotect, "_in_remote_session", lambda pid: False):
            self.assertFalse(selfprotect._serves_device(CLI, DEV))

    def test_the_connection_has_to_be_of_that_process(self):
        """Quién es se mira en /proc por su número; que la conexión sea suya, con el pidfd de la conexión, después."""
        said, order = "remote:" + DEV, []
        with self.serving(DEV):
            serves = selfprotect._serves_device
            with mock.patch.object(selfprotect, "_serves_device", lambda *a: order.append("who") or serves(*a)), \
                    mock.patch.object(selfprotect.Keeper, "_peer_is", lambda k, p: order.append("peer")):
                self.assertEqual(self.channel(said), accounts.UNKNOWN)
        self.assertEqual(order, ["who", "peer"])

        def sent(fd, sig):
            if fd != 9:
                raise ProcessLookupError(fd)
        verified = []
        with mock.patch("signal.pidfd_send_signal", sent, create=True), \
                mock.patch.object(selfprotect, "_conn_verified",
                                  lambda c, fd, pid, cloexec=False: verified.append(cloexec) or c != "otro"):
            for peer, want in ((None, False), ((CLI, 9, None), True), ((CLI, 8, None), False), ((CLI, None, None), False),
                               ((GUARD, 9, None), False), ((CLI, 9, "otro"), False)):
                self.k._tl = mock.Mock(peer=peer)
                self.assertIs(self.k._peer_is(CLI), want, peer)
        self.assertTrue(verified and all(verified), "V1: con close-on-exec (un papel que se gana por lo que se es)")
        with mock.patch("signal.pidfd_send_signal", mock.Mock(side_effect=AttributeError), create=True):
            self.k._tl = mock.Mock(peer=(CLI, 9, None))
            self.assertFalse(self.k._peer_is(CLI))

    def test_the_socket_of_the_connection_is_at_hand_while_it_is_answered(self):
        seen = []
        with mock.patch.object(selfprotect.Keeper, "_handle_request", lambda k, c, pid: seen.append((k._tl.peer, c, pid))):
            self.ask({"op": "status"})
        peer, c, pid = seen[0]
        self.assertEqual((peer[0], pid), (CLI, CLI))
        self.assertIs(peer[2], c)

    def by_key(self, name, channel):
        return self.ask({"op": "authorize", "account": name, "perm": "decide", "key": KEY, "code": "000000",
                         "channel": channel})

    def test_the_channels_it_does_not_know_share_one_count_with_the_limit(self):
        whys = [self.by_key("ana", f"x{i}")["why"] for i in range(8)]
        self.assertEqual(whys, ["denied"] * (throttle.FREE + 1) + ["locked"] * (7 - throttle.FREE))
        self.assertEqual(set(self.fails("ana")), {accounts.UNKNOWN})

    def test_a_request_that_checks_no_code_spends_nothing(self):
        """Un código solo, por un canal que no se reconoce, no se mira: no es un fallo de nadie."""
        for good in (False, True):
            whys = {self.by_code("mperez", "operate", f"remote:{i:08x}", None if good else "000000")["why"]
                    for i in range(20)}
            self.assertEqual(whys, {"channel"})
        self.assertFalse(any((e or {}).get("days") for e in self.fails().values()))
        self.assertEqual([self.by_key("mperez", "local")["wait"] for _ in range(throttle.FREE)], [0] * throttle.FREE)

    def test_it_closes_after_a_hundred_and_says_so_once(self):
        for _ in range(throttle.WINDOW_MAX + 5):
            self.by_key("mperez", "remote:ffffffff")
            self.now += throttle.CAP_S + 1
        r = self.by_key("mperez", "remote:eeeeeeee")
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
class TheSessionOfADevice(unittest.TestCase):
    """De quién cuelga la orden de un equipo: una sesión de la cuenta de `arx remote` en el sshd del sistema."""
    SSHD, SESSION, UID = "/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", 990

    def seen(self, procs, good, pid=CLI, uid=UID, start=None, strict=lambda p: True):
        """`procs`: {pid: (padre, ejecutable, cuenta o (real, efectiva))}; `good`: los que son el sshd del sistema;
        `start`: cuándo empezó cada uno (si no se dice, todos a la vez); `strict`: procid.user_session."""
        def protected(exe, p, **kw):
            self.assertEqual((exe, kw), (None, {"verify_package": False}), "el proceso, sin preguntar por su paquete")
            return os.path.basename(procs[p][1].removesuffix(" (deleted)")) if p in good else None

        def account(name):
            self.assertEqual(name, remote.ACCOUNT)
            if uid is None:
                raise KeyError(name)
            return mock.Mock(pw_uid=uid)

        def status(p):
            who = procs[p][2] if p in procs else None
            return None if who is None else {"uid": [*(who if isinstance(who, tuple) else (who, who)), 0, 0]}
        with mock.patch.object(selfprotect, "_stat",
                               lambda p: (procs[p][0], (start or {}).get(p, 1000)) if p in procs else None), \
                mock.patch.multiple(procid, running_exe=lambda p: procs[p][1] if p in procs else None,
                                    protected=protected, user_session=strict, _status=status), \
                mock.patch("pwd.getpwnam", account):
            return selfprotect._in_remote_session(pid)

    def chain(self, session=SESSION, who=UID, listener=SSHD):
        return {CLI: (50, "/usr/bin/python3.13", 0), 50: (49, "/usr/bin/sudo", 0), 49: (48, "/usr/bin/sudo", 0),
                48: (47, "/usr/bin/dash", self.UID), 47: (46, session, who), 46: (45, session, 0),
                45: (1, listener, 0)}

    def test_a_session_of_the_account(self):
        self.assertTrue(self.seen(self.chain(), {47, 46, 45}))
        self.assertTrue(self.seen(self.chain(self.SSHD), {47, 46, 45}), "OpenSSH de antes de 9.8")
        gone = self.chain(self.SESSION + " (deleted)")
        self.assertTrue(self.seen(gone, {47}), "actualizado con la sesión abierta: lo decide procid")
        orphan = {**self.chain(), 46: (1, self.SESSION, 0)}
        self.assertTrue(self.seen(orphan, {47, 46}), "el que escucha se reinició")

    def test_one_that_is_not_of_a_package_through_the_one_that_listens(self):
        own = self.chain("/usr/local/libexec/sshd-session", listener="/usr/local/sbin/sshd")
        self.assertTrue(self.seen(own, {45}))
        self.assertFalse(self.seen(own, set()))
        self.assertFalse(self.seen({**own, 46: (44, "/usr/bin/bash", 0), 44: (45, self.SESSION, 0)}, {44, 45}),
                         "con algo en medio no es de ese sshd")

    def test_a_session_of_another_account(self):
        self.assertFalse(self.seen(self.chain(who=0), {47, 46, 45}))
        self.assertFalse(self.seen(self.chain(who=1000), {47, 46, 45}))
        under = {**self.chain(), 48: (40, "/usr/bin/su", 0), 40: (39, self.SESSION, 0), 39: (45, self.SESSION, 0)}
        self.assertFalse(self.seen(under, {39, 40, 45}))

    def test_the_account_is_the_real_one_and_the_effective_one(self):
        for who in ((self.UID, 0), (0, self.UID), (self.UID, 1000), None):
            self.assertFalse(self.seen(self.chain(who=who), {47, 46, 45}), who)

    def test_the_session_has_to_be_clean_whatever_its_binary(self):
        """Lo estricto se pide a la sesión del usuario, aunque quien la reconozca sea el sshd de root de encima."""
        asked = []
        own = self.chain("/usr/local/libexec/sshd-session", listener="/usr/local/sbin/sshd")
        for tree, good in ((own, {45}), (self.chain(), {47, 46, 45})):
            self.assertFalse(self.seen(tree, good, strict=lambda p: asked.append(p)))
        self.assertEqual(asked, [47, 47])
        self.assertTrue(self.seen(own, {45}, strict=lambda p: p == 47), "a los de root se les pide lo suyo")

    def test_above_the_session_only_root(self):
        for who in (self.UID, 1000, (0, self.UID), None):
            tree = {**self.chain("/usr/local/libexec/sshd-session"), 46: (45, self.SESSION, who)}
            self.assertFalse(self.seen(tree, {46, 45}), who)

    def test_each_one_started_before_what_it_runs(self):
        tree = self.chain()
        self.assertTrue(self.seen(tree, {47}, start={CLI: 9, 50: 8, 49: 8, 48: 7, 47: 7}))
        self.assertFalse(self.seen(tree, {47}, start={CLI: 9, 50: 5, 49: 8, 48: 5, 47: 5}), "antes que su nieto, y no que su hijo")
        for late in (50, 49, 48, 47):
            self.assertFalse(self.seen(tree, {47, 46, 45}, start={late: 1001}), late)
        self.assertFalse(self.seen(self.chain("/usr/local/libexec/sshd-session"), {46, 45}, start={46: 1001}))

    def test_without_ssh(self):
        self.assertFalse(self.seen({CLI: (50, "/usr/bin/python3.13", 0), 50: (1, "/usr/bin/bash", 0)}, set()))
        self.assertFalse(self.seen({}, set()))
        self.assertFalse(self.seen(self.chain(), set()), "se llama sshd y no lo es")
        self.assertFalse(self.seen(self.chain(), {47, 46, 45}, uid=None), "sin la cuenta de arx remote")
        loop = {CLI: (50, "/usr/bin/bash", 0), 50: (CLI, "/usr/bin/bash", 0)}
        self.assertFalse(self.seen(loop, set()))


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
        seen = k._seen_now()
        for c, e in mine.items():                       # venían con hora de pared: en el tiempo del gate, lo máximo
            self.assertEqual(got[c]["days"], {self.day(): sum(e["days"].values())}, c)
            self.assertEqual(got[c]["streak"], e["streak"], c)
            self.assertEqual(got[c]["until"], seen[1] + throttle.CAP_S if e["until"] else 0, c)
        self.assertEqual(got[accounts.UNKNOWN]["days"], {self.day(): throttle.WINDOW_MAX})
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
        self.assertEqual(sum(k.auth["fails"]["mperez"]["remote:" + DEV]["days"].values()), 9)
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


@_fakeproc.isolated
class TheFreeTriesAreOfTheAccount(_Gate):
    """Los intentos que no esperan son de la cuenta: los comparten la terminal, sus equipos y los canales que no se
    reconocen. La espera es de cada canal y empieza con un fallo suyo."""
    def setUp(self):
        super().setUp()
        self.enrol(DEV, "mperez")
        for c in ("telegram", "console"):
            self.assertTrue(accounts.bind_channel(c, "luis")[0])
        self.start()

    def bad(self, channel, name="mperez", code="000000"):
        return self.ask({"op": "authorize", "account": name, "perm": "decide", "key": KEY, "code": code,
                         "channel": channel})

    def test_three_between_all_of_them(self):
        with self.serving(DEV):
            waits = [self.bad(c)["wait"] for c in ("local", "x", "remote:" + DEV)]
            self.assertEqual(waits, [0, 0, 0])
            self.assertEqual([self.bad(c)["wait"] for c in ("x", "local", "remote:" + DEV)], [throttle.BASE_S] * 3)
            self.assertEqual({self.bad(c)["why"] for c in ("x", "local", "remote:" + DEV)}, {"locked"})

    def test_after_them_the_first_failure_of_a_channel_waits(self):
        for _ in range(throttle.FREE):
            self.assertEqual(self.bad("x")["wait"], 0)
        self.assertEqual(self.bad("local")["wait"], throttle.BASE_S)
        self.assertEqual(self.bad("x")["wait"], throttle.BASE_S)

    def test_the_other_ones_never_make_a_wait_longer(self):
        """Lo de otro canal adelanta la primera espera; de la escalera, cada uno la suya."""
        own = []
        for i in range(8):
            for _ in range(3):
                self.bad("x")
            own.append(self.bad("local")["wait"])
            self.now += throttle.CAP_S + 1
        self.assertEqual(own, [max(throttle.BASE_S, throttle.wait_after(n)) for n in range(1, 9)])

    def test_the_owner_is_never_kept_out_by_another_channel(self):
        """Por muchos fallos que haya en otro, en el suyo prueba en el acto, y al acertar vuelve a empezar."""
        for _ in range(12):
            self.bad("x")
            self.now += throttle.CAP_S + 1
        self.bad("x")
        self.assertEqual(self.bad("x")["why"], "locked")
        self.assertEqual(self.login("mperez", KEY), "mperez")
        self.assertEqual(self.bad("local")["wait"], throttle.BASE_S)        # un fallo suyo espera lo de una primera vez
        self.now += throttle.BASE_S + 1
        self.assertEqual(self.login("mperez", KEY), "mperez")
        with self.serving(DEV):
            self.assertEqual(self.bad("remote:" + DEV)["wait"], throttle.BASE_S)

    def test_another_account_has_its_own(self):
        for _ in range(throttle.FREE + 1):
            self.bad("x")
        self.assertEqual(self.bad("local", "ana")["wait"], 0)

    def test_telegram_and_the_console_have_their_own_in_both_directions(self):
        def chat(channel):
            with self.as_guardian():
                return self.ask({"op": "code", "account": "luis", "code": "000000", "perm": "decide",
                                 "channel": channel})["wait"]
        for c in ("telegram", "console"):
            for first, then in ((c, "local"), ("local", c)):
                self.k.auth["fails"].clear()
                for by in (first, then):
                    waits = [chat(by) if by == c else self.bad("local", "luis")["wait"] for _ in range(throttle.FREE + 1)]
                    self.assertEqual(waits, [0] * throttle.FREE + [throttle.BASE_S], (first, then, by))

    def test_each_chat_is_telegram(self):
        """Un canal con a quién detrás («telegram:7») es de los del guardián, y no gasta ni recibe los de otros."""
        e = {"streak": 2, "days": {throttle._day(1.0): 2}}
        for channel, other, spent in (("telegram:7", "local", 0), ("local", "telegram:7", 0), ("local", "telegramas", 2),
                                      ("local", "remote:" + DEV, 2)):
            self.assertEqual(accounts._free_spent({channel: {}, other: e}, channel, {}, (None, 1.0)), spent, (channel, other))

    def test_they_come_back_in_two_days(self):
        for _ in range(throttle.FREE):
            self.bad("x")
        self.now += 2 * throttle.DAY_S
        self.assertEqual(self.bad("local")["wait"], 0)

    def test_what_counts_as_spent(self):
        now = 1_800_000_000.0
        day, before, old = (throttle._day(now - n * throttle.DAY_S) for n in (0, 1, 2))
        spent = throttle.free_spent
        self.assertEqual(spent([], now), 0)
        self.assertEqual(spent([{"streak": 1, "days": {day: 1}}, {"streak": 1, "days": {before: 1}}], now), 2)
        self.assertEqual(spent([{"streak": 9, "days": {day: 9}}], now), throttle.FREE)
        self.assertEqual(spent([{"streak": 0, "days": {day: 9}}], now), 0, "su racha acabó en un acierto")
        self.assertEqual(spent([{"streak": 9, "days": {old: 9}}], now), 0)
        self.assertEqual(spent([{"streak": 9, "days": {old: 8, day: 1}}], now), 1)
        self.assertEqual(spent([None, "x", {"streak": "?", "days": {day: 1}}, {"streak": 1, "days": None}], now), 0)
        self.assertEqual(spent([{"streak": -5, "days": {day: 5}}, {"streak": 2, "days": {day: 2}}], now), 2)


class WithoutTheGate(_Accounts):
    """Lo mismo con las cuentas en el disco (un servidor sin la autoprotección)."""
    def setUp(self):
        super().setUp()
        self.superadmin()

    def bad(self, channel, now=T0):
        before = len(self.records)
        accounts.authenticate("mperez", "otra", "000000", now, channel)
        return [r for r in self.records[before:] if r != "account_auth_failed"]

    def waits(self, channel, now=T0):
        e = accounts.load()["accounts"]["mperez"]["throttle"].get(channel) or {}
        return max(0, int((e.get("until") or 0) - now))

    def test_three_between_all_of_them(self):
        said = [self.bad(c) for c in ("local", "remote:" + DEV, "remote:" + DEV)]
        self.assertEqual((said, self.waits("remote:" + DEV)), ([[], [], []], 0))
        self.assertEqual(self.bad("local"), ["account_locked_out"], "la primera espera se avisa, sea cual sea el fallo")
        self.assertEqual(self.waits("local"), throttle.BASE_S)
        self.assertEqual(self.bad("telegram"), [])
        self.assertEqual(self.waits("telegram"), 0)

    def test_the_ones_of_the_guardian_have_their_own(self):
        for c in ("telegram", "console"):
            for first, then in ((c, "local"), ("local", c)):
                for full in (False, True):
                    d = accounts.load()
                    d["accounts"]["mperez"].pop("throttle", None)
                    accounts._save(d)
                    accounts._MEM["fails"].clear()
                    with mock.patch.object(accounts, "_persist", lambda d: False) if full else contextlib.nullcontext():
                        for by in (first, then):
                            for _ in range(throttle.FREE):
                                self.bad(by)
                            self.assertEqual(0 if full else self.waits(by), 0, (first, then, by))
                            self.assertIsNone(accounts._mem_blocked("mperez", by, T0), (first, then, by))

    def test_the_first_wait_says_where_the_others_went(self):
        said = []
        with mock.patch.object(accounts, "_record", lambda kind, sev, detail, **e: said.append(detail)):
            for c in ("remote:" + DEV, "remote:" + DEV, "local", "local"):
                self.bad(c)
            self.assertIn("ya se habían gastado por sus otras vías", said[-1])
            self.assertNotIn("seguidos", said[-1])
            for _ in range(2):
                accounts.authenticate("mperez", "otra", "000000", T0 + throttle.CAP_S + 1, "telegram")
            for _ in range(throttle.FREE):
                self.bad("telegram")
            self.assertTrue(any("4 intentos fallidos seguidos por telegram" in x for x in said), said)

    def test_the_memory_of_another_account_is_not_of_this_one(self):
        self.member("mperez", "ana", "admin")
        with mock.patch.object(accounts, "_persist", lambda d: False):
            for _ in range(throttle.FREE):
                accounts.authenticate("ana", "otra", "000000", T0, "remote:" + DEV)
            self.bad("local")
            self.assertIsNone(accounts._mem_blocked("mperez", "local", T0))

    def test_the_longest_wait_is_said_once(self):
        now, said = T0, []
        for _ in range(12):
            said += self.bad("local", now)
            now += throttle.CAP_S + 1
        self.assertEqual(said, ["account_locked_out"] * 2)

    def test_with_the_disk_full_too(self):
        with mock.patch.object(accounts, "_persist", lambda d: False):
            for c in ("local", "remote:" + DEV, "local"):
                self.bad(c)
            self.assertIsNone(accounts._mem_blocked("mperez", "local", T0))
            self.bad("remote:" + DEV)
            self.assertEqual(accounts._mem_blocked("mperez", "remote:" + DEV, T0), ("wait", throttle.BASE_S + 1))
        self.assertIsNone(accounts._mem_blocked("mperez", "local", T0))

    def test_what_the_disk_holds_counts_with_it_full(self):
        for _ in range(throttle.FREE):
            self.bad("local")
        with mock.patch.object(accounts, "_persist", lambda d: False):
            self.bad("remote:" + DEV)
        self.assertEqual(accounts._mem_blocked("mperez", "remote:" + DEV, T0), ("wait", throttle.BASE_S + 1))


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
