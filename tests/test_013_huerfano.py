"""0.1.3: el valor de salida del conjunto del núcleo y su recuperación con las 12 palabras (arx protect recover-set).

Los sobres y las llaves de verdad, el gate (un Keeper) con cuentas de prueba, y el núcleo simulado: un conjunto que admite
un valor una vez. La carga de los programas y el recorrido entero se comprueban en una máquina.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx import accounts, config, setexit  # noqa: E402
from arx.modules import bpflsm, doctor, gatecalm, selfprotect, setrecover  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402

BOOT, NAME = "boot-1", "arx-sec-77"
SET = "/sys/fs/bpf/" + NAME
ENT = bytes(range(16))


class Envelopes(unittest.TestCase):
    """setexit: la llave de las palabras y los sobres."""

    @classmethod
    def setUpClass(cls):
        cls.seed = setexit.words_public(ENT)
        cls.accts = {"accounts": {"ana": {"status": "active", "seed": cls.seed},
                                  "eva": {"status": "active", "seed": {"hash": "x"}},
                                  "leo": {"status": "invited", "seed": cls.seed},
                                  "mia": {"status": "disabled", "seed": cls.seed}}}
        cls.secret = setexit.words_secret(ENT, bytes.fromhex(cls.seed["xs"]))
        cls.have, cls.without = setexit.keys(cls.accts)
        cls.v1, cls.v2 = b"\x11" * 32, b"\x22" * 32

    def doc(self, *values, boot=BOOT, name=NAME):
        d = {}
        for v in values:
            d = setexit.document(boot, name, setexit.seal(v, self.have, boot, name), setexit.gens(d, boot, name))
        return json.loads(json.dumps(d))

    def test_the_key_comes_from_the_words_and_its_own_salt(self):
        self.assertEqual(set(self.seed), {"xk", "xs"})
        self.assertNotEqual(setexit.words_public(ENT)["xk"], self.seed["xk"])
        self.assertNotIn(self.secret.hex(), json.dumps(self.seed))

    def test_only_accounts_in_use(self):
        self.assertEqual((sorted(self.have), self.without), (["ana"], ["eva"]))

    def test_it_opens_newest_first(self):
        d = self.doc(self.v1, self.v2)
        self.assertEqual(setexit.open_values(d, BOOT, NAME, "ana", self.secret), [self.v2, self.v1])
        self.assertEqual(setexit.can(d, BOOT, NAME), ["ana"])

    def test_bound_to_the_boot_the_set_and_the_account(self):
        d = self.doc(self.v1)
        self.assertEqual(setexit.open_values(d, "boot-2", NAME, "ana", self.secret), [])
        self.assertEqual(setexit.open_values(d, BOOT, "arx-sec-78", "ana", self.secret), [])
        self.assertEqual(setexit.open_values({**d, "boot": "boot-2"}, "boot-2", NAME, "ana", self.secret), [])
        self.assertEqual(setexit.open_values({**d, "set": "arx-sec-78"}, BOOT, "arx-sec-78", "ana", self.secret), [])
        moved = {**d, "gens": [{"eva": d["gens"][0]["ana"]}]}
        self.assertEqual(setexit.open_values(moved, BOOT, NAME, "eva", self.secret), [])
        self.assertEqual(setexit.open_values(d, BOOT, NAME, "ana", b"\x05" * 32), [])

    def test_a_few_generations_and_any_document(self):
        d = self.doc(*(bytes([i]) * 32 for i in range(1, 9)))
        self.assertEqual(len(d["gens"]), setexit.GENS_MAX)
        for odd in (None, [], {}, {"boot": BOOT, "set": NAME, "gens": 5}, {"boot": BOOT, "set": NAME, "gens": [3]},
                    {"boot": BOOT, "set": NAME, "gens": [{"ana": 7}, {"ana": "zz"}]}):
            self.assertEqual(setexit.open_values(odd, BOOT, NAME, "ana", self.secret), [])


class Kernel:
    """Un conjunto fijado: sus valores, y si alguien vivo está registrado."""

    def __init__(self):
        self.values, self.held, self.claims = set(), True, []

    def claim(self, path, value, following, me, btf_path=None):
        self.claims.append(value)
        if self.held:
            return errno.EBUSY, None
        if value not in self.values:
            return errno.EPERM, None
        self.values, self.held = {following}, True
        return errno.EINPROGRESS, Sec(self)


class Sec:
    pinned, path, schema, created = True, SET, bpflsm.SET_SCHEMA, False

    def __init__(self, kernel, ready=True):
        self.kernel, self.ready, self.fds, self.closed = kernel, ready, {}, False

    def exit_ready(self):
        return self.ready

    def exit_put(self, values):
        self.kernel.values = set(values)

    def withdraw(self, me):
        self.kernel.held = False

    def close(self):
        self.closed = True


class TheGate(_Gate):
    """setrecover, con el gate de las cuentas."""

    def setUp(self):
        super().setUp()
        self.kernel = Kernel()
        self.start()
        self.k.started_mono = float("-inf")
        for obj, name, new in ((setrecover, "_boot", lambda: BOOT),
                               (bpflsm.SecretGuard, "claim", self.kernel.claim)):
            p = mock.patch.object(obj, name, new)
            p.start()
            self.addCleanup(p.stop)
        self.k._registered = lambda: True
        self.k._relay_set_why = lambda path: None
        self.k._probe_set = lambda req: {"ok": True}
        self.k._handover_proof = lambda req: None
        self.k._check_adopted = lambda: None
        self.k._establish_secrets = self.establish

    def establish(self, force=False):
        self.assertEqual(self.k._handover["path"], SET)
        self.k._handover = None
        self.k.sec, self.k.sec_state, self.k.totp_wait = Sec(self.kernel), "kernel", False

    def with_set(self):
        self.k.sec = Sec(self.kernel)
        setrecover.sync(self.k)

    def orphan(self):
        """El gate siguiente, esperando: nadie registrado en el conjunto."""
        self.with_set()
        self.kernel.held = False
        self.k.sec, self.k.sec_state, self.k.totp_wait = None, "waiting", True
        self.k.__dict__.pop("_exit_mark", None)
        self.k._orphans_told = lambda: [SET] if self.k.sec is None else None

    def recover(self, account="mperez", words=None):
        return self.ask({"op": "recover_set", "account": account,
                         "seed": " ".join(self.seed) if words is None else words})

    def doc(self):
        return config.read_json(config.state_dir() / setexit.FILE, {})

    # ── con su conjunto ──
    def test_a_value_and_an_envelope_for_each_account(self):
        self.with_set()
        self.assertEqual(len(self.kernel.values), 1)
        self.assertEqual(setexit.can(self.doc(), BOOT, NAME), ["ana", "luis", "mperez"])
        self.assertNotIn(next(iter(self.kernel.values)).hex(), json.dumps(self.doc()))
        self.assertEqual(setrecover.status(self.k), {"ready": True, "accounts": ["ana", "luis", "mperez"], "without": []})

    def test_with_only_accounts_of_before_it_says_so(self):
        for a in self.k.accts["accounts"].values():
            for key in ("xk", "xs"):
                a["seed"].pop(key, None)
        self.with_set()
        self.assertEqual(self.kernel.values, set())
        st = setrecover.status(self.k)
        self.assertEqual((st["ready"], st["accounts"], st["without"]), (True, [], ["ana", "luis", "mperez"]))

    def test_the_same_value_until_something_changes(self):
        self.with_set()
        first = set(self.kernel.values)
        setrecover.sync(self.k)
        self.assertEqual(self.kernel.values, first)
        accts = dict(self.k.accts["accounts"])
        accts.pop("luis")
        self.k.accts = {**self.k.accts, "accounts": accts}
        setrecover.sync(self.k)
        self.assertNotEqual(self.kernel.values, first)
        self.assertEqual(sorted(self.doc()["gens"][0]), ["ana", "mperez"])
        second = set(self.kernel.values)
        os.unlink(config.state_dir() / setexit.FILE)
        setrecover.sync(self.k)
        self.assertNotEqual(self.kernel.values, second)
        self.assertEqual(len(self.doc()["gens"]), 1)

    def test_what_cannot_be_written_leaves_the_value_as_it_was(self):
        self.with_set()
        first = set(self.kernel.values)
        self.k.__dict__.pop("_exit_mark")
        with mock.patch.object(config, "write_json", side_effect=OSError(errno.ENOSPC, "full")):
            setrecover.sync(self.k)
        self.assertEqual(self.kernel.values, first)

    def test_not_at_the_start_nor_on_a_set_of_before(self):
        self.k.started_mono = setrecover.time.monotonic()
        self.with_set()
        self.assertEqual(self.kernel.values, set())
        self.assertTrue(self.k._exit_wait and "_exit_wait" in gatecalm.WAITING)
        self.k.started_mono = float("-inf")
        setrecover.sync(self.k)
        self.assertFalse(self.k._exit_wait)
        self.assertEqual(len(self.kernel.values), 1)
        self.kernel.values, _ = set(), os.unlink(config.state_dir() / setexit.FILE)
        self.k.sec = Sec(self.kernel, ready=False)
        setrecover.sync(self.k)
        self.assertEqual((self.kernel.values, self.doc()), (set(), {}))
        self.assertFalse(setrecover.status(self.k)["ready"])

    # ── sin nadie ──
    def test_the_words_bring_the_set_back(self):
        self.orphan()
        value = next(iter(self.kernel.values))
        self.assertEqual(setrecover.status(self.k)["sets"], {NAME: ["ana", "luis", "mperez"]})
        got = self.recover()
        self.assertEqual((got["ok"], got.get("codes")), (True, True), got)
        self.assertEqual(self.kernel.claims, [value])
        self.assertNotIn(value, self.kernel.values)
        self.assertIn("self_set_recovered", self.events())
        self.assertFalse(self.k.grants)
        self.assertNotIn(" ".join(self.seed), json.dumps(list(self.k.events), default=str))
        # y otra vez, con las mismas palabras: el valor que dejó en su sitio también está guardado para ellas
        following = next(iter(self.kernel.values))
        self.kernel.held, self.k.sec, self.k.totp_wait = False, None, True
        self.assertTrue(self.recover()["ok"])
        self.assertEqual(self.kernel.claims[-1], following)

    def test_wrong_words_count_as_in_recover(self):
        self.orphan()
        other = " ".join(accounts.new_seed())
        got = [self.recover(words=other) for _ in range(12)]
        self.assertEqual(got[0]["why"], "denied")
        self.assertEqual(got[-1]["why"], "locked")
        self.assertGreater(got[-1]["wait"], 0)
        self.assertEqual(self.recover()["why"], "locked")
        self.assertEqual(self.kernel.claims, [])
        self.assertIn("self_auth_refused", self.events())

    def test_only_while_it_waits_for_one_that_nobody_holds(self):
        self.with_set()
        self.assertEqual(self.recover()["why"], "not waiting")
        self.orphan()
        self.kernel.held = True
        self.assertEqual(self.recover()["why"], "held")
        self.assertIn("self_set_recover_refused", self.events())
        before = self.doc()
        for _ in range(setexit.GENS_MAX + 1):
            self.assertEqual(self.recover()["why"], "held")
        self.assertEqual(self.doc(), before)
        self.kernel.claims.clear()
        self.k._relay_set_why = lambda path: "not the recorded one"
        self.assertEqual(self.recover()["why"], "not the recorded one")
        self.assertEqual(self.kernel.claims, [])

    def test_the_files_still_closed_ask_to_wait_and_present_nothing(self):
        self.orphan()
        with mock.patch.object(config, "write_json", side_effect=PermissionError(errno.EPERM, "closed")):
            got = self.recover()
        self.assertEqual((got["why"], got["wait"]), ("trees", setrecover.CLOSED_WAIT_S))
        self.assertEqual(self.kernel.claims, [])
        self.assertTrue(self.recover()["ok"])

    def test_an_account_without_a_key_or_an_envelope(self):
        self.orphan()
        os.unlink(config.state_dir() / setexit.FILE)
        self.assertEqual(self.recover()["why"], "no value")
        a = self.k.accts["accounts"]["mperez"]
        a = {**a, "seed": {k: v for k, v in a["seed"].items() if k not in ("xk", "xs")}}
        self.k.accts = {**self.k.accts, "accounts": {**self.k.accts["accounts"], "mperez": a}}
        self.assertEqual(self.recover()["why"], "no key")
        self.assertEqual(self.kernel.claims, [])

    def test_admitted_and_not_adopted_this_gate_leaves_the_set(self):
        def raises(*_a, **_k):
            raise OSError(errno.EMFILE, "no descriptors")

        def refused(force=False):
            self.k._handover, self.k.sec_state = None, "waiting: handover refused (x)"
        for name, bad in (("_handover_proof", lambda req: "unsure: x"), ("_handover_proof", raises),
                          ("_establish_secrets", refused), ("_establish_secrets", raises)):
            with self.subTest(name=name, bad=bad.__name__):
                self.orphan()
                with mock.patch.object(self.k, name, bad), contextlib.suppress(OSError):
                    self.assertFalse((self.recover() or {}).get("ok"))
                self.assertIsNone(self.k.sec)
                self.assertIsNone(self.k._handover)
                self.assertFalse(self.kernel.held)
                got = self.recover()
                self.assertTrue(got["ok"], got)
        self.orphan()
        with mock.patch.object(setrecover, "_ids", raises):
            self.assertFalse(self.recover()["ok"])
        self.assertTrue(self.recover()["ok"])

    def test_adopted_it_stays_registered(self):
        self.orphan()
        with mock.patch.object(Sec, "withdraw") as gone, mock.patch.object(self.k, "_load_held", side_effect=OSError(5, "x")):
            self.k._establish_secrets = lambda: (self.establish(), setattr(self.k, "totp_wait", True))
            with contextlib.suppress(OSError):
                self.recover()
        self.assertIsNotNone(self.k.sec)
        gone.assert_not_called()

    def test_not_presented_the_file_stays_as_it_was(self):
        self.orphan()
        before = self.doc()
        with mock.patch.object(bpflsm.SecretGuard, "claim", side_effect=OSError(errno.EMFILE, "no descriptors")):
            for _ in range(setexit.GENS_MAX + 1):
                self.assertIn("no descriptors", self.recover()["why"])
                self.assertEqual(self.doc(), before)
        self.assertTrue(self.recover()["ok"])

    def test_admitted_without_a_set_the_file_keeps_the_next_value(self):
        self.orphan()
        before, claim = self.doc(), self.kernel.claim

        def half(*a, **k):
            code, _g = claim(*a, **k)
            self.kernel.held = False
            return code, None
        with mock.patch.object(bpflsm.SecretGuard, "claim", half):
            self.assertEqual(self.recover()["why"], "admitted, not adopted")
        self.assertNotEqual(self.doc(), before)
        self.assertTrue(self.recover()["ok"])

    def test_the_file_is_read_with_the_state_in_hand(self):
        self.orphan()
        real, owned = setrecover._read, []

        def read():
            owned.append(self.k.state_lock._is_owned())
            return real()
        with mock.patch.object(setrecover, "_read", read):
            self.assertTrue(self.recover()["ok"])
        self.assertTrue(owned and all(owned), owned)

    def test_files_that_do_not_open_ask_to_wait_before_the_words(self):
        self.orphan()
        self.k.events.clear()
        with mock.patch.object(config, "write_json", side_effect=PermissionError(errno.EPERM, "closed")), \
                mock.patch.object(self.k, "_authorize", side_effect=AssertionError("asked")):
            got = self.recover()
        self.assertEqual((got["why"], got["wait"]), ("trees", setrecover.CLOSED_WAIT_S))
        self.assertEqual(self.events(), [])

    def test_when_the_files_open_the_set_is_pinned_in_the_next_round(self):
        k, shut = self.k, [True]
        k._trees_shut, k._persist_auth = lambda: shut[0], lambda **_k: True
        for state, soon in (("unpinned (not written)", True), ("kernel", False)):
            with self.subTest(state=state):
                shut[0], k.sec_state = True, state
                k._auth_later, k._waiting_next, k._repin_at, k._repin_wait = True, 0.0, 1e18, 600.0
                k._write_waiting()
                self.assertEqual((k._repin_at, k._auth_later), (1e18, True))
                shut[0] = False
                k._write_waiting()
                self.assertEqual((k._repin_at, k._repin_wait) == (0.0, selfprotect.REPIN_FIRST_S), soon)
                self.assertFalse(k._auth_later)
                k._auth_later, k._repin_at = True, 1e18       # abierto ya: nada que adelantar
                k._write_waiting()
                self.assertEqual(k._repin_at, 1e18)

    # ── la orden ──
    def command(self, typed, status, answers):
        asked, out = [], io.StringIO()

        def ask(req, timeout=3.0, **_kw):
            if req["op"] == "status":
                return status
            asked.append(req)
            return answers.pop(0)
        with mock.patch.object(selfprotect, "ask_gate", ask), mock.patch.object(os, "geteuid", lambda: 0), \
                mock.patch.object(sys, "stdin", io.StringIO(typed)), mock.patch.object(setrecover.time, "sleep"), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = setrecover.command(types.SimpleNamespace())
        return code, asked, out.getvalue()

    def test_the_command_asks_for_the_account_and_the_words(self):
        st = {"secrets": "waiting", "orphaned": [SET], "set_exit": {"sets": {NAME: ["ana", "mperez"]}, "without": []}}
        code, asked, out = self.command("ana\nuno dos\n", st, [{"ok": False, "why": "trees"}, {"ok": True, "codes": True}])
        self.assertEqual((code, len(asked)), (0, 2))
        self.assertEqual((asked[1]["account"], asked[1]["seed"]), ("ana", "uno dos"))
        self.assertIn("Recuperado", out)
        self.assertNotIn("uno dos", out)
        code, asked, out = self.command("", {**st, "set_exit": {"sets": {NAME: []}}}, [])
        self.assertEqual((code, asked), (1, []))
        self.assertIn("reiniciar el servidor", out)
        code, asked, out = self.command("", {"secrets": "kernel", "orphaned": None}, [])
        self.assertEqual((code, asked), (1, []))
        self.assertIn("nada que recuperar", out)


class TheMaps(unittest.TestCase):
    """SecretGuard con sus mapas en memoria: el registro del gate admitido y los guardianes en `exit`."""
    ME = (4242, 777)
    GUARD = (300, bpflsm.ROLE_GUARD, 55)

    def setUp(self):
        self.maps = {n: {} for n in ("who", "lead", "gone", "exit")}
        self.fds, self.writes, self.faults = {}, [], {}
        for name, new in (("obj_get", self.obj_get), ("map_info", lambda fd: {"id": self.id_of(self.fds[fd])}),
                          ("map_update", self.update), ("map_delete", self.delete), ("exit_claim", self.exit_claim),
                          ("map_items", lambda fd, *_a, **_k: dict(self.maps[self.fds[fd]])),
                          ("SEC_MAPS", ("who", "lead", "gone", "exit")), ("SEC_OPTIONAL", ())):
            p = mock.patch.object(bpflsm, name, new)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(bpflsm.SecretGuard, "adopt", self.adopt)
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def id_of(name):
        return int(hashlib.sha256(name.encode()).hexdigest()[:6], 16)

    def hit(self, what):
        if self.faults.get(what):
            self.faults[what] -= 1
            raise OSError(errno.EIO, what)

    def obj_get(self, path, *_a):
        name = os.path.basename(path)
        self.hit("get " + name)
        fd = os.open(os.devnull, os.O_RDONLY)
        self.fds[fd] = name
        return fd

    def update(self, fd, key, value, *_a):
        self.hit("update " + self.fds[fd])
        self.writes.append(self.fds[fd])
        self.maps[self.fds[fd]][key] = value

    def delete(self, fd, key):
        return self.maps[self.fds[fd]].pop(key, None) is not None

    def exit_claim(self, _id, _value, _following):
        if self.maps["who"]:
            return errno.EBUSY
        self.maps["exit"][bpflsm.exit_key(bpflsm.EXIT_CLAIMED)] = bpflsm.who_key(self.ME[0], bpflsm.ROLE_GATE, self.ME[1])
        return errno.EINPROGRESS

    def adopt(self, path, ids, _btf=None):
        self.hit("adopt")
        fds = {n: self.obj_get(os.path.join(path, n)) for n in ids}
        g = bpflsm.SecretGuard(None, fds, dict(ids), False)
        g.who = {struct.unpack("<IIQ", k) for k in self.maps["who"]}
        self.addCleanup(g.close)
        return g

    def claim(self):
        return bpflsm.SecretGuard.claim(SET, b"v" * 32, b"n" * 32, self.ME)

    def test_admitted_and_registered(self):
        code, g = self.claim()
        self.assertEqual((code, set(self.maps["who"])),
                         (errno.EINPROGRESS, {bpflsm.who_key(self.ME[0], bpflsm.ROLE_GATE, self.ME[1])}))
        self.assertEqual((len(self.maps["lead"]), self.maps["exit"]), (1, {}))
        g.withdraw(self.ME)
        self.assertEqual((self.maps["who"], self.maps["lead"], self.maps["exit"]), ({}, {}, {}))
        self.assertEqual(self.claim()[0], errno.EINPROGRESS)

    def test_what_fails_after_it_is_admitted_leaves_nobody_registered(self):
        for what in ("adopt", "get lead", "update who", "update lead"):
            with self.subTest(what=what):
                self.faults[what] = 1
                self.assertEqual(self.claim(), (errno.EINPROGRESS, None))
                self.assertEqual((self.maps["who"], self.maps["lead"], self.maps["exit"]), ({}, {}, {}))
                code, g = self.claim()
                self.assertEqual((code, g is not None), (errno.EINPROGRESS, True))
                g.withdraw(self.ME)

    def test_what_fails_before_it_is_presented_is_an_error(self):
        self.faults["get who"] = 1
        with self.assertRaises(OSError):
            self.claim()
        self.assertEqual(self.maps["exit"], {})

    def test_still_registered_is_an_error(self):
        _code, g = self.claim()
        with mock.patch.object(bpflsm, "map_delete", lambda fd, key: False), self.assertRaises(OSError):
            g.withdraw(self.ME)
        g.withdraw(self.ME)

    def test_the_guardians_are_written_once_for_each_map(self):
        g = self.adopt(SET, {n: self.id_of(n) for n in bpflsm.SEC_MAPS})
        gate = (self.ME[0], bpflsm.ROLE_GATE, self.ME[1])
        g.set_who({gate, self.GUARD})
        self.assertEqual(list(self.maps["exit"].values()), [bpflsm.who_key(*self.GUARD)])
        self.writes.clear()
        for relay in range(3):
            g.set_who({gate, self.GUARD, (400 + relay, bpflsm.ROLE_RELAY, 9)})
        self.assertNotIn("exit", self.writes)
        other = (301, bpflsm.ROLE_GUARD, 56)
        g.set_who({gate, other})
        self.assertEqual(list(self.maps["exit"].values()), [bpflsm.who_key(*other)])
        self.maps["exit"], g.ids["exit"] = {}, 5              # otro mapa en su sitio
        g.set_who({gate, other})
        self.assertEqual(list(self.maps["exit"].values()), [bpflsm.who_key(*other)])
        g.set_who({gate})
        self.assertEqual(self.maps["exit"], {})

    def test_too_many_guardians_leave_no_value_each_time(self):
        g = self.adopt(SET, {n: self.id_of(n) for n in bpflsm.SEC_MAPS})
        many = {(500 + n, bpflsm.ROLE_GUARD, 1) for n in range(bpflsm.EXIT_GUARDS + 1)}
        value = bpflsm.exit_key(bpflsm.EXIT_VALUE, b"v" * 32)
        for _ in range(2):
            self.maps["exit"][value] = b"\0" * 16
            g._exit_guards(many, prune=True)
            self.assertNotIn(value, self.maps["exit"])

    def test_a_set_of_before_gets_the_guardians_it_has(self):
        g = self.adopt(SET, {n: self.id_of(n) for n in bpflsm.SEC_MAPS if n != "exit"})
        g.set_who({(self.ME[0], bpflsm.ROLE_GATE, self.ME[1]), self.GUARD})
        self.assertEqual(self.maps["exit"], {})
        g.path, g.schema, seen = SET, bpflsm.SET_SCHEMA - 1, []

        def new_maps():
            g.fds["exit"], g.ids["exit"] = self.obj_get("exit"), self.id_of("exit")
        g.fds["occupied"] = self.obj_get("occupied")
        self.maps["occupied"] = {}
        g._new_maps, g.mend = new_maps, lambda *_a: seen.append(list(self.maps["exit"].values()))
        self.assertTrue(g.upgrade_programs())
        self.assertEqual(seen, [[bpflsm.who_key(*self.GUARD)]])
        g.path = None


class TheWayOutThatIs(unittest.TestCase):
    """doctor y protect status dicen la salida que hay en cada caso."""

    def check(self, st):
        with mock.patch.object(selfprotect, "ask_gate", lambda *a, **k: st), \
                mock.patch.object(sys, "platform", "linux"):
            return doctor.check_gate_secrets({"protect": {"enabled": True}})

    def test_with_an_envelope_the_command_and_without_the_restart(self):
        st = {"secrets": "waiting", "orphaned": [SET], "totp_wait": True, "set_exit": {"sets": {NAME: ["ana"]}}}
        got = self.check(st)
        self.assertEqual(got["status"], doctor.FAIL)
        self.assertIn("arx protect recover-set", got["fix"])
        self.assertIn("ana", got["fix"])
        for box in (None, {"sets": {NAME: []}, "without": ["ana"]}):
            fix = self.check({**st, "set_exit": box})["fix"]
            self.assertIn("reiniciar el servidor", fix)
            self.assertNotIn("recover-set", fix)

    def test_an_account_of_before_is_a_low_warning(self):
        st = {"secrets": "kernel", "secrets_pinned": True, "set_exit": {"ready": True, "accounts": ["ana"], "without": ["eva"]}}
        got = self.check(st)
        self.assertEqual(got["status"], doctor.WARN)
        self.assertIn("eva", got["detail"])
        self.assertEqual(self.check({**st, "set_exit": {"ready": True, "without": []}})["status"], doctor.OK)
        self.assertEqual(self.check({**st, "set_exit": {"ready": False, "without": ["eva"]}})["status"], doctor.OK)


if __name__ == "__main__":
    unittest.main()
