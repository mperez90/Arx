"""0.1.2 · lo que cuesta Arx en reposo: el gate le pregunta a systemd lo justo para saber que nada ha cambiado, relee la
base de paquetes y recorre los descendientes de Arx solo si cambiaron, y el guardián prueba los puertos por trozos.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import sdbus  # noqa: E402
from arx.modules import arxprog, bpflsm, coreguard, corevouch, gate, gateown, kbrake, kguard, kshield, pkgseal, procid, resumeguard, rootcheck, rpmdb, rushguard, selfprotect, snapkeep, statsig, vitals  # noqa: E402
from _nohost import next_tick, no_installed_arx  # noqa: E402
from test_0112_cuentas_sdbus import FakeSystemd, _Fake  # noqa: E402

GUARD, GATE = "arx.service", "arx-gate.service"
UNIT, SERVICE = "org.freedesktop.systemd1.Unit", "org.freedesktop.systemd1.Service"


class LooseProperties(_Fake):
    """sdbus.ask: varias propiedades sueltas, en una ida y vuelta."""

    def ask(self, *names):
        return sdbus.ask([(sdbus.unit_path(GUARD), iface, name) for iface, name in names], self.path)

    def test_in_the_order_asked_and_none_for_what_it_does_not_have(self):
        self.assertEqual(self.ask((SERVICE, "MainPID"), (UNIT, "NoExiste"), (UNIT, "ActiveState")), [4242, None, "active"])
        self.assertEqual(self.sd.calls, [(sdbus.unit_path(GUARD), SERVICE, "MainPID"), (sdbus.unit_path(GUARD), UNIT, "NoExiste"),
                                         (sdbus.unit_path(GUARD), UNIT, "ActiveState")])

    def test_nobody_answers(self):
        self.assertIsNone(sdbus.ask([(sdbus.unit_path(GUARD), UNIT, "ActiveState")], self.path + "-no"))

    def test_a_reply_of_another_shape_is_not_a_value(self):
        with mock.patch.object(FakeSystemd, "one", classmethod(lambda cls, f, v: cls.reply(f, {}))):
            self.assertIsNone(self.ask((SERVICE, "MainPID")))
        real = FakeSystemd.one
        with mock.patch.object(FakeSystemd, "one", classmethod(lambda cls, f, v: real(f, v).replace(b"\x08\x01g\0\x01v", b"\x08\x01g\0\x01g"))):
            self.assertIsNone(self.ask((SERVICE, "MainPID")))      # dice que no es una propiedad, aunque se pudiera leer como tal

    def test_a_signal_on_the_way_is_noted_if_it_names_what_is_followed(self):
        self.addCleanup(sdbus._heard.update, dict(sdbus._heard))
        sdbus.follow([GUARD, GATE])
        for signal, want in ((FakeSystemd.signal(sdbus.unit_path("cron.service"), "PropertiesChanged"), False),
                             (FakeSystemd.signal(sdbus.unit_path("arx-gate.servicex"), "PropertiesChanged"), False),
                             (FakeSystemd.signal(sdbus.unit_path(GATE), "PropertiesChanged"), True),
                             (FakeSystemd.signal(sdbus.MANAGER[0], "UnitNew", "(so)", (GUARD, sdbus.unit_path(GUARD))), True),
                             (FakeSystemd.signal(sdbus.MANAGER[0], "Reloading"), True)):
            before = sdbus.heard()
            self.sd.first = [signal]
            self.assertEqual(self.ask((SERVICE, "MainPID")), [4242])
            self.assertEqual((sdbus.heard() is not before, sdbus.heard() is sdbus.heard()), (want, True), signal)

    def test_what_a_cut_connection_carried_may_have_been_ours(self):
        before = sdbus.heard()
        sdbus.forget_connection()
        self.assertIsNot(sdbus.heard(), before)


class TheBeginRace(_Fake):
    drop = 1

    def test_it_is_asked_again(self):
        self.assertEqual(sdbus.ask([(sdbus.unit_path(GUARD), SERVICE, "MainPID")], self.path), [4242])


class _Units(unittest.TestCase):
    """El hilo de las unidades, vuelta a vuelta, con un systemd que cuenta lo que se le pregunta."""

    def setUp(self):
        self.now, self.full, self.light, self.answers = 1000.0, [], [], True
        self.state = {u: {"ActiveState": "active", "MainPID": pid, "changed": 5} for u, pid in ((GUARD, 500), (GATE, 600))}
        self.read, self.units = 7, (GUARD, GATE)
        no_installed_arx(self)
        for p in (mock.patch.dict(selfprotect._unit_cache, {"on": True, "data": {}, "at": {}}),
                  mock.patch.dict(selfprotect._unit_since, clear=True),
                  mock.patch.dict(selfprotect._unit_full, {"at": -1e18, "units": (), "marks": None, "heard": None}),
                  mock.patch.dict(sdbus._heard, {"words": (), "last": None}),
                  mock.patch.object(selfprotect, "_followed_units", lambda: self.units),
                  mock.patch.object(selfprotect, "_read_unit_code", lambda unit, shown: [f"code {self.read}"]),
                  mock.patch.object(arxprog, "verify_pending", lambda: None),
                  mock.patch.object(selfprotect.time, "monotonic", lambda: self.now),
                  mock.patch.object(sdbus, "ask", self.ask), mock.patch.object(sdbus, "show_many", self.show_many)):
            p.start()
            self.addCleanup(p.stop)

    def ask(self, questions):
        self.light.append(len(questions))
        if not self.answers:
            return None
        of = {sdbus.unit_path(u): d for u, d in self.state.items()}
        return [7 if obj == sdbus.MANAGER[0] else of[obj]["changed" if name.startswith("StateChange") else name]
                for obj, _iface, name in questions]

    def show_many(self, units, props):
        self.full.append(units)
        return {u: {"ActiveState": self.state[u]["ActiveState"], "MainPID": str(self.state[u]["MainPID"])} for u in units} \
            if self.answers else None

    def turns(self, n=1):
        for _ in range(n):
            self.now += selfprotect.UNIT_CACHE_S
            selfprotect._keep_units()

    def pid(self, unit=GUARD):
        return selfprotect._systemd_main(unit)


class WhatIsAskedInRest(_Units):
    def test_a_minute_with_nothing_new(self):
        """Lo que cuesta: en un minuto, 30 idas y vueltas de cinco propiedades y una lectura entera. Si esto sube, sube la
        CPU de Arx en todos los servidores, y también la de systemd."""
        self.turns()
        self.full.clear(), self.light.clear()
        for _ in range(30):
            self.turns()
            self.assertEqual(set(selfprotect._unit_cache["at"].values()), {self.now})      # lo que hay, confirmado
        self.assertEqual((len(self.light), sum(self.light), len(self.full)), (30, 150, 1))
        self.assertEqual((self.pid(), self.pid(GATE), selfprotect.unit_cache_stale()), (500, 600, []))

    def test_one_that_begins_to_be_followed_is_not_one_that_got_no_answer(self):
        self.turns(3)
        self.units = (GUARD, GATE, "arx-dnsearly.service")
        p = mock.patch.object(selfprotect, "_identity_units", lambda: self.units)
        p.start()
        self.addCleanup(p.stop)
        self.assertEqual(selfprotect.unit_cache_stale(), ["arx-dnsearly.service"])      # de ella no se sabe nada aún
        self.assertEqual(selfprotect.units_unanswered(), [])
        with mock.patch.object(sdbus, "ask", lambda questions: None), mock.patch.object(sdbus, "show_many", lambda *a, **k: {}):
            self.turns()
            first = self.now
            self.assertEqual(selfprotect.units_unanswered(first), [])
            self.assertIn("arx-dnsearly.service", selfprotect.units_unanswered(first + selfprotect.UNIT_SAY_S + 0.1))
            self.turns()                                   # y otra vuelta sin respuesta no vuelve a empezar la cuenta
            self.assertIn("arx-dnsearly.service", selfprotect.units_unanswered(first + selfprotect.UNIT_SAY_S + 0.1))

    def test_a_slow_answer_ends_what_is_known_at_once_and_is_said_later(self):
        """Lo que se sabe caduca a los UNIT_STALE_S; el aviso espera a UNIT_SAY_S, y si systemd contesta antes no lo hay."""
        self.turns(3)
        for u in (GUARD, GATE):
            selfprotect._unit_since[u] = self.now - 1000
        heard = max(selfprotect._unit_cache["at"].values())
        late = heard + selfprotect.UNIT_STALE_S + 1
        self.assertEqual((sorted(selfprotect.unit_cache_stale(late)), selfprotect.units_unanswered(late)), (sorted((GUARD, GATE)), []))
        self.assertEqual(sorted(selfprotect.units_unanswered(heard + selfprotect.UNIT_SAY_S + 1)), sorted((GUARD, GATE)))

    def test_every_change_is_there_on_the_next_turn(self):
        for change in (lambda: self.state[GUARD].update(MainPID=501), lambda: self.state[GATE].update(changed=6, ActiveState="failed")):
            self.turns(2)
            self.full.clear()
            change()
            self.turns()
            self.assertEqual(self.full, [self.units])
            for unit in self.units:
                self.assertEqual((self.pid(unit), selfprotect._systemd_show(unit, ("ActiveState",))["ActiveState"]),
                                 (self.state[unit]["MainPID"], self.state[unit]["ActiveState"]))
            self.turns(3)
            self.assertEqual(len(self.full), 1)

    def test_a_signal_that_names_them_is_enough(self):
        self.turns(2)
        self.full.clear()
        sdbus._heard["last"] = object()
        self.turns(3)
        self.assertEqual(len(self.full), 1)

    def test_one_that_passes_while_it_is_read_is_not_lost(self):
        self.turns(2)
        self.full.clear()
        sdbus._heard["last"] = object()

        def between(units, props):
            got = self.show_many(units, props)
            sdbus._heard["last"] = object()
            return got
        with mock.patch.object(sdbus, "show_many", between):
            self.turns()
        self.turns(3)
        self.assertEqual(len(self.full), 2)

    def test_a_whole_read_that_did_not_come_out_is_asked_again(self):
        for fails in (lambda units, props: None, mock.Mock(side_effect=sdbus.Error("no"))):
            self.turns(2)
            self.full.clear()
            sdbus._heard["last"] = object()                    # solo lo dijo la señal: las marcas son las mismas
            with mock.patch.object(sdbus, "show_many", fails):
                try:
                    self.turns()
                except sdbus.Error:
                    pass
            self.turns(3)
            self.assertEqual(len(self.full), 1)
        sdbus._heard["last"] = object()
        with mock.patch.object(selfprotect, "_read_unit_code", side_effect=OSError("no")), self.assertRaises(OSError):
            self.turns()
        self.full.clear()
        self.turns(3)
        self.assertEqual(len(self.full), 1)

    def test_while_a_unit_is_changing_it_is_read_whole(self):
        self.state[GUARD]["ActiveState"] = "deactivating"      # su ControlPID cambia sin que cambie el estado
        self.turns(3)
        self.assertEqual(len(self.full), 3)

    def test_the_followed_units_are_others(self):
        self.turns(2)
        self.full.clear()
        self.state["arx-dnsearly.service"], self.units = {"ActiveState": "active", "MainPID": 700, "changed": 5}, (*self.units, "arx-dnsearly.service")
        self.turns(2)
        self.assertEqual(self.full, [self.units])
        self.assertIn(sdbus.unit_path("arx-dnsearly.service").encode() + b"\0", sdbus._heard["words"])
        self.state["arx-gate-relay.service"] = {"ActiveState": "inactive", "MainPID": 700, "changed": 5}      # tantas como antes y
        self.units = (GUARD, GATE, "arx-gate-relay.service")                                                # con las mismas marcas
        self.turns()
        self.assertEqual((len(self.full), selfprotect._systemd_show("arx-gate-relay.service", ("ActiveState",))), (2, {"ActiveState": "inactive"}))

    def test_without_an_answer_what_there_is_runs_out(self):
        self.turns(2)
        self.answers = False
        self.full.clear()
        self.turns(3)
        self.assertEqual(self.full, [])                        # y no se le pregunta más
        self.assertEqual((selfprotect.unit_cache_stale(), self.pid()), ([GUARD, GATE], None))
        self.state[GUARD]["MainPID"], self.answers = 502, True
        self.turns()
        self.assertEqual((selfprotect.unit_cache_stale(), self.pid()), ([], 502))

    def test_a_change_that_could_not_be_read_whole_is_read_later(self):
        self.turns(2)
        self.state[GUARD]["MainPID"] = 503
        with mock.patch.object(sdbus, "show_many", lambda units, props: None):
            self.turns()
        self.assertEqual(self.pid(), 500)
        self.turns()
        self.assertEqual(self.pid(), 503)

    def test_their_files_are_looked_at_on_every_turn(self):
        self.turns(2)
        self.read = 8
        self.turns()
        self.assertEqual(selfprotect._unit_code(GUARD), ["code 8"])


class WhatTheGateReadsAgain(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.status = os.path.join(d.name, "status")
        self.addCleanup(vitals._kubelet_here.update, sig=None, ok=False)
        vitals._kubelet_here.update(sig=None, ok=False)

    def write(self, *names):
        with open(self.status, "w") as f:
            for name in names:
                f.write(f"Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n")
        os.utime(self.status, (1000, 1000 + len(names)))

    def test_the_package_database_only_when_it_changes(self):
        reads = []
        real = pkgseal.read_status
        with mock.patch.object(pkgseal, "read_status", lambda path: reads.append(path) or real(path)), \
                mock.patch("arx.modules.statsig.settled", return_value=True):
            for names, want in ((("sshd",), False), (("sshd", "kubelet"), True), (("sshd", "otro", "mas"), False)):
                self.write(*names)
                self.assertEqual([vitals.kubelet_installed(self.status) for _ in range(5)], [want] * 5)
        self.assertEqual(len(reads), 3)

    def test_the_one_of_rpm_too(self):
        asked, gen = [], ["a"]
        db = mock.Mock(header_of=lambda name: asked.append(name) or "cabecera")
        with mock.patch.object(rpmdb, "db", lambda: db), mock.patch.object(rpmdb, "generation", lambda: gen[0]):
            for g, n in (("a", 1), ("b", 2), (None, 5)):         # None: rpm está escribiendo, y cada vez se mira
                gen[0] = g
                self.assertEqual([vitals.kubelet_installed("/no/existe") for _ in range(3)], [True] * 3)
                self.assertEqual(len(asked), n)

    def test_the_descendants_of_arx_only_if_somebody_was_born(self):
        k = selfprotect.Keeper({})
        walks, last, now, mains, alive = [], [77], [100.0], {GUARD: 500, GATE: 600}, {500: 1, 501: 1, 600: 1}
        with mock.patch.object(selfprotect, "arx_procs", lambda: walks.append(1) or {500: 1, 501: 4, 600: 2}), \
                mock.patch.object(procid, "births", lambda: last[0]), \
                mock.patch.object(selfprotect, "_main_pid", mains.get), \
                mock.patch.object(selfprotect, "_stat", lambda p: (1, alive[p]) if p in alive else None), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]):
            for change, n in ((lambda: None, 1), (lambda: None, 1), (lambda: last.__setitem__(0, 78), 2),
                              (lambda: mains.update({GUARD: 900}), 3), (lambda: now.__setitem__(0, 111.0), 4),
                              (lambda: selfprotect._ambiguous.update({GATE: [1, 2]}), 5), (lambda: last.__setitem__(0, None), 6),
                              (lambda: None, 7)):
                change()
                self.assertEqual((k._arx_procs(), len(walks)), ({500: 1, 501: 4, 600: 2}, n))
            selfprotect._ambiguous.clear()
            last[0] = 79
            k._arx_procs()
            for start in (None, 2):                          # terminó, y su pid es ahora de otro: sin recorrer nada, ya no está
                alive.pop(501, None) if start is None else alive.update({501: start})
                self.assertEqual((k._arx_procs(), len(walks)), ({500: 1, 600: 2}, 8))
            alive[501] = 1
            self.assertEqual(k._arx_procs(), {500: 1, 501: 4, 600: 2})
            last[0] = 80
            alive.pop(600)
            self.assertEqual((k._arx_procs(), len(walks)), ({500: 1, 501: 4}, 9))                  # terminó mientras se miraba

    def test_a_link_to_nothing_or_to_a_folder_is_no_tool(self):
        d = os.path.realpath(os.path.dirname(self.status))
        os.makedirs(f"{d}/usr/bin/sub")
        for name, to in (("gone", "nowhere"), ("loop", "loop"), ("folder", "sub")):
            os.symlink(to, f"{d}/usr/bin/{name}")
        with mock.patch.object(kshield, "TOOL_DIRS", (f"{d}/usr/bin",)), \
                mock.patch.object(procid, "trusted_file", os.stat):
            self.assertEqual(kshield.find_tools(("gone", "loop", "folder", "sub")), [])

    def test_a_tool_is_resolved_only_where_it_is(self):
        d = os.path.realpath(os.path.dirname(self.status))
        os.makedirs(f"{d}/usr/bin")
        os.symlink("usr/bin", f"{d}/bin")
        for path in ("usr/bin/lvm", "usr/bin/fsck"):
            with open(f"{d}/{path}", "w"):
                pass
        os.symlink("lvm", f"{d}/usr/bin/swapon")
        seen, real = [], os.path.realpath
        with mock.patch.object(kshield, "TOOL_DIRS", (f"{d}/usr/bin", f"{d}/bin", f"{d}/no")), \
                mock.patch.object(procid, "trusted_file", lambda p: None if p.endswith("fsck") else os.stat(p)), \
                mock.patch.object(kshield.os.path, "realpath", lambda p: seen.append(p) or real(p)):
            self.assertEqual(kshield.find_tools(("lvm", "swapon", "fsck", "blkid")), [f"{d}/usr/bin/lvm"])
            self.assertEqual(seen[3:], [f"{d}/usr/bin/swapon"])           # solo un enlace lleva a otro sitio
            with mock.patch("arx.modules.statsig.settled", return_value=True), \
                    mock.patch.object(kshield.os, "listdir", side_effect=os.listdir) as read:
                for change, want, n in ((None, ["lvm"], 1), (None, ["lvm"], 1), ("blkid", ["lvm", "blkid"], 2), (None, ["lvm", "blkid"], 2)):
                    if change:
                        with open(f"{d}/usr/bin/{change}", "w"):
                            pass
                        os.utime(f"{d}/usr/bin", (5, 5))
                    self.assertEqual(kshield.find_tools(("lvm", "blkid")), [f"{d}/usr/bin/{x}" for x in want])
                    self.assertEqual([c.args for c in read.call_args_list], [(f"{d}/usr/bin",)] * n)      # solo si cambió

    def test_the_exceptions_read_the_mounts_and_the_processes_once(self):
        d = os.path.realpath(os.path.dirname(self.status))
        tools = [f"{d}/{n}" for n in ("runc", "crun", "lvm", "blkid")]
        for p in tools:
            with open(p, "w"):
                pass
        sh = kshield.ShieldMaps.__new__(kshield.ShieldMaps)
        sh.hashes, sh.learned_rt, sh.exempt = set(), {}, {}
        kept, mark = {}, kshield.runtime_mark
        for name in ("exempt", "hashes", "swapdevs", "arxid"):
            setattr(sh, f"set_{name}", lambda v, name=name: kept.__setitem__(name, v))
        mounts = f"1 0 0:31 / / rw - x x rw\nmal\n3 1 0:x / {d} rw - x x rw\n2 1 0:45 / {d} rw - x x rw\n"
        with mock.patch.object(kguard, "own_mountinfo", return_value=mounts) as read, mock.patch.object(kshield, "_comms", return_value={}) as walk, \
                mock.patch.object(kshield, "find_tools", lambda names: [p for p in tools if os.path.basename(p) in names]), \
                mock.patch.object(kshield, "verified_files", frozenset), mock.patch.object(kshield, "RUNTIME_GLOBS", ()), \
                mock.patch.object(kshield, "RUNTIME_CONFIGS", ()), mock.patch.object(kshield, "runtime_mark", lambda p: (*mark(p)[:4], {p})), \
                mock.patch.object(kshield, "swap_devices", set), mock.patch.object(kshield, "arx_ids", set), \
                mock.patch.object(kshield.unitpowers, "interpreters", dict):
            self.assertEqual(sorted(sh.refresh()), sorted(tools))
            self.assertEqual((read.call_count, walk.call_count), (1, 1))
            self.assertFalse(sh.stale())
            self.assertEqual(read.call_count, 2)
            next_tick(d)
            os.utime(tools[0], (7, 7))
            self.assertTrue(sh.stale())
        self.assertEqual({struct.unpack("<QIIq", k)[1] for k in kept["exempt"]}, {kguard.kernel_dev(0, 45)})
        self.assertEqual(kept["hashes"], set(tools[:2]))

    def test_a_program_that_did_not_change_is_not_checked_again(self):
        true = os.path.realpath("/usr/bin/true" if os.path.exists("/usr/bin/true") else "/bin/true")
        asked, setid = [], struct.pack("<IIIII", 0x02000001, 1 << 7, 0, 0, 0)
        far = os.stat(true).st_ctime_ns + 10 ** 12

        def keys(seen, now=far):
            with mock.patch.object(statsig, "_clock", lambda: now), mock.patch.object(kguard, "own_mountinfo", return_value=""), \
                    mock.patch.object(kshield, "exe_key_of", lambda p, mountinfo=None: b"k" * 24), \
                    mock.patch.object(kshield, "key_is", lambda key, st: True), mock.patch.object(kguard, "FCAPS_MAX", 2):
                return kguard.fcap_keys([true, "/no/such"], getxattr=lambda p, name: asked.append(p) or setid, seen=seen)
        seen: dict = {}
        self.assertEqual([keys(seen), keys(seen), len(asked)], [{b"k" * 24}, {b"k" * 24}, 1])
        seen[true] = (("other",), b"old")                                # cambió: se comprueba otra vez
        self.assertEqual([keys(seen), len(asked)], [{b"k" * 24}, 2])
        seen.clear()
        recent = os.stat(true).st_ctime_ns + 1                            # y mientras no se asienta, siempre
        self.assertEqual([keys(seen, recent), keys(seen, recent), len(asked)], [{b"k" * 24}, {b"k" * 24}, 4])
        self.assertEqual([keys(None), keys(None), len(asked)], [{b"k" * 24}, {b"k" * 24}, 6])
        seen.update({f"/{i}": (None, b"") for i in range(5)})
        keys(seen)
        self.assertEqual(list(seen), [true])                             # y no crece

    def test_the_one_that_covers_the_kernel_remembers_them(self):
        k, told, turns_ = selfprotect.Keeper.__new__(selfprotect.Keeper), [], [set(), set()]
        k.lock, k.events, k.accounts, k.mg, k.kc, k.fcap_paths = threading.Lock(), [], None, None, None, ["/x"]
        k._sync_kcover = k._lineage_tick = k._peek_readers = lambda: None
        k.maps = mock.Mock()

        class Watch:
            def wait(self, timeout):
                if not turns_:
                    raise SystemExit
                k._kc_at["accounts"] = -1e9
                return turns_.pop()
        k._kc_at = {"accounts": 0.0, "mounted": time.monotonic()}
        with mock.patch.object(kguard, "SliceWatch", Watch), mock.patch.object(selfprotect.time, "sleep", lambda s: None), \
                mock.patch.object(kguard, "fcap_keys", lambda paths, seen=None: told.append((paths, seen)) or set()), \
                self.assertRaises(SystemExit):
            k._kc_loop()
        self.assertEqual([p for p, _ in told], [["/x"]] * 2)
        self.assertIsNotNone(told[0][1])
        self.assertIs(told[0][1], told[1][1])

    def test_a_runtime_that_did_not_change_is_not_checked_again(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        runc = os.path.join(d, "runc")
        with open(runc, "wb") as f:
            f.write(b"x")
        sh, asked, key = kshield.ShieldMaps.__new__(kshield.ShieldMaps), [], [b"a"]
        sh._runtime_paths, sh._rt_sig = [runc, runc + "-no"], ((runc, b"a"), (runc + "-no", b"a"))
        with mock.patch.object(statsig, "_clock", lambda: os.stat(d).st_ctime_ns + 10 ** 13), \
                mock.patch.object(kguard, "own_mountinfo", return_value=""), \
                mock.patch.object(kshield, "exe_key_of", lambda p, mountinfo=None: asked.append(p) or key[0]):
            self.assertEqual([sh.stale(), sh.stale(), len(asked)], [False, False, 2])
            key[0] = b"b"
            with open(runc, "ab") as f:
                f.write(b"y")
            self.assertEqual([sh.stale(), sh.stale(), len(asked)], [True, True, 6])      # hasta que alguien lo pone al día
            sh._rt_sig = ((runc, b"b"), (runc + "-no", b"b"))
            self.assertEqual([sh.stale(), sh.stale(), len(asked)], [False, False, 8])
            sh._rt_sig = ((runc, b"c"),)                                                # lo que se guardó cambió: se mira
            self.assertTrue(sh.stale())
            sh._rt_sig = ((runc, b"b"), (runc + "-no", b"b"))
            sh.stale()
            with open(runc + "-no", "wb"):
                pass
            before = len(asked)
            sh.stale()
            self.assertGreater(len(asked), before)                                      # y uno que no estaba, también

    def test_the_mounts_are_read_in_order_and_once(self):
        text = "1 0 0:31 / / rw - x x rw\n2 1 0:x / /srv rw - x x rw\n3 1 0:40 / /srv/mis\\040datos rw - x x rw\n" \
               "4 1 0:41 / /srv/mis\\040datos rw - x x rw\n"
        kguard._mounted.cache_clear()
        with mock.patch.object(kguard, "textlines", side_effect=kguard.textlines) as split:
            for path, minor in (("/srv/mis datos/a", 41), ("/srv/mis datos", 41), ("/srv/mis datosb", 31), ("/srv", 31)):
                self.assertEqual(kguard.sb_dev(path, text), kguard.kernel_dev(0, minor))       # el de encima, el último
        self.assertEqual(split.call_count, 1)

    def test_only_an_engine_says_where_its_runtime_is(self):
        d = os.path.realpath(os.path.dirname(self.status))
        for pid, comm in (("10", "dockerd"), ("11", "containerd-shim-runc-v2"), ("12", "nginx"), ("x", "dockerd")):
            os.makedirs(f"{d}/proc/{pid}")
            os.makedirs(f"{d}/opt/{comm}", exist_ok=True)
            with open(f"{d}/proc/{pid}/comm", "w") as f:
                f.write(comm[:15] + "\n")
            for n in (comm, "runc"):
                with open(f"{d}/opt/{comm}/{n}", "w"):
                    pass
            os.symlink(f"{d}/opt/{comm}/{comm}", f"{d}/proc/{pid}/exe")
        with mock.patch.object(kshield, "RUNTIME_GLOBS", ()), mock.patch.object(kshield, "RUNTIME_CONFIGS", ()), \
                mock.patch.object(procid, "trusted_file", os.stat):
            comms = kshield._comms(f"{d}/proc")
            self.assertEqual(comms, {"10": "dockerd", "11": "containerd-shim", "12": "nginx"})
            want = [f"{d}/opt/{n}/runc" for n in ("containerd-shim-runc-v2", "dockerd")]
            self.assertEqual(sorted(kshield.engine_runtimes(f"{d}/proc", comms)), want)
            self.assertEqual(sorted(kshield.engine_runtimes(f"{d}/proc")), want)


# Los hilos del gate que dan vueltas aunque no pase nada: (dónde, su función, la espera o esperas, el periodo en segundos).
ROUNDS = {
    "main": (gate, "loop_once", ("0 if late else POLL_MS / 1000 if due is None else min(due, POLL_MS / 1000)",), gate.POLL_MS / 1000),
    # late: algo leído por el hilo auxiliar; due: un fichero a medio guardar
    "arx-kcover": (selfprotect, "_kc_loop", ("kguard.POLL_S",), kguard.POLL_S),
    "arx-gate-limits": (gate, "loop", ("LIMITS_EVERY_S",), gate.LIMITS_EVERY_S),
    "arx-gate-watchdog": (gate, "_watchdog", ("THREADS_EVERY_S",), gate.THREADS_EVERY_S),
    "arx-gate-shutdown": (selfprotect, "_follow_loop", ("FOLLOW_S",), selfprotect.FOLLOW_S),
    "arx-readers": (selfprotect, "_readers_loop", ("READERS_WAIT_S", "READERS_AGAIN_S"), selfprotect.READERS_WAIT_S),
    "arx-stop": (selfprotect, "_loop", ("STOP_LOOK_S", "STOP_AGAIN_S"), selfprotect.STOP_LOOK_S),
    "arx-gate-units": (selfprotect, "_units_loop", ("UNIT_CACHE_S",), selfprotect.UNIT_CACHE_S),
    "arx-gate-apart": (gate, "_settle_loop", ("SETTLE_AGAIN_S",), gate.SETTLE_AGAIN_S),
    "arx-kbrake": (kbrake, "_links_loop", ("LINKS_EVERY_S",), kbrake.LINKS_EVERY_S),
    "arx-gate-writer": (gate, "_run", ("WRITER_IDLE_S",), gate.WRITER_IDLE_S),
    "arx-corevouch": (corevouch, "run", ("wait", "TICK_S"), corevouch.IDLE_S),      # TICK_S: si no pudo esperar un aviso
    "arx-vlive": (selfprotect, "_vlive_loop", ("self._vlive_round()",), selfprotect.LIVE_SEED_S),     # mira si algo pide otra pasada
    "arx-gate-vigil": (gate, "threads_vigil", ("VIGIL_EVERY_S",), gate.VIGIL_EVERY_S),
}
# Los que esperan a que alguien llame, los de una sola vez, los que solo están con una ventana de cuenta abierta o un sospechoso (arx-gateown)
# y los que no son del gate.
NO_ROUNDS = {"arx-gate-protect", "arx-gate-client", "arx-gate-leave", "arx-gate-start-cap", "arx-close", "arx-close-", "arx-close-links", "arx-epoch", "arx-kbrake-load", "arx-burst-load", "arx-gate-burst",
             "arx-gate-burst-dir", "arx-gate-burst-pkg", "arx-gate-burst-who", "arx-still", "arx-still-load", "arx-canary",
             "arx-cg2-options", "arx-gateown", "arx-gatewake", "arx-held", "arx-hibernated", "arx-kdump-accept",
             "arx-launched", "arx-secrets-relay", "arx-tpm-seal", "arx-vlive-maps"}
# Los de una sola vez que la vuelta del gate lanza de nuevo cada tanto: (dónde, quién dice cuándo, la espera, el periodo).
RELAUNCHED = {"arx-hold": (snapkeep, "due", "self.EVERY_S", snapkeep.Held.EVERY_S)}      # con versiones de recuperación en LVM
# 874: arx-vlive mira dos veces por minuto si algo pide otra pasada; que otro hilo lo avisara sería leer ese mapa en cada vuelta suya.
ROUNDS_PER_MIN = 874


class HowOftenTheGateWakes(unittest.TestCase):
    """En reposo, el gate se despierta lo que dice ROUNDS. Un hilo nuevo se apunta aquí con su periodo; si la suma pasa de lo que hay,
    busca antes quién lo despierte (un evento del núcleo, una señal de systemd, un inotify)."""

    def test_every_thread_is_written_down(self):
        names = set()
        for mod in (gate, gateown, snapkeep, selfprotect, kbrake, resumeguard, rushguard, kshield, bpflsm, kguard, coreguard):
            with open(mod.__file__, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            for call in ast.walk(tree):
                if isinstance(call, ast.Call) and ast.unparse(call.func) == "threading.Thread":
                    name = next((k.value for k in call.keywords if k.arg == "name"), None)
                    names.add(name.value if isinstance(name, ast.Constant) else name.values[0].value if isinstance(name, ast.JoinedStr) else None)
                elif isinstance(call, ast.Call) and ast.unparse(call.func) == "self.disp.start" and call.args:
                    names.add(call.args[0].value)
        self.assertEqual(names, set(ROUNDS) - {"main"} | set(RELAUNCHED) | NO_ROUNDS)

    def test_each_one_waits_what_it_says(self):
        for thread, (mod, func, want, _) in ROUNDS.items():
            with open(mod.__file__, encoding="utf-8") as f:
                tree = ast.parse(f.read())
            found = []
            for fn in ast.walk(tree):
                if isinstance(fn, ast.FunctionDef) and fn.name == func:
                    found.append({ast.unparse(c.args[-1]) for c in ast.walk(fn) if isinstance(c, ast.Call) and c.args
                                  and ast.unparse(c.func).rsplit(".", 1)[-1] in ("wait", "sleep", "select", "poll", "_woken")})
            self.assertIn(set(want), [w - {"0", "max(0.0, UNIT_SOON_S - (time.monotonic() - last))"} for w in found], thread)     # sin esperar, o tras un aviso

    def test_the_ones_launched_again_wait_too(self):
        for thread, (mod, func, want, _) in RELAUNCHED.items():
            with open(mod.__file__, encoding="utf-8") as f:
                fn = next(n for n in ast.walk(ast.parse(f.read())) if isinstance(n, ast.FunctionDef) and n.name == func)
            self.assertIn(want, {ast.unparse(n) for n in ast.walk(fn)}, thread)

    def test_and_all_of_them_together_are_not_more(self):
        self.assertLessEqual(sum(60 / every for *_, every in (*ROUNDS.values(), *RELAUNCHED.values())), ROUNDS_PER_MIN)


class WhatTheGuardianAsksAgain(unittest.TestCase):
    def test_the_gate_every_turn_while_something_is_new_and_less_often_in_calm(self):
        now, asked, marks = [1000.0], [], ["a"]
        answer = {"started": 5.0, "registered": True, "accounts": "x"}

        def turns(n):
            asked.clear()
            for _ in range(n):
                now[0] += selfprotect.SECRETS_RELAY_S
                selfprotect._secrets_relay_once()
            return len(asked)
        with mock.patch.dict(selfprotect._relay_seen, {"marks": None, "since": -1e18, "asked": -1e18}), \
                mock.patch.object(selfprotect.time, "monotonic", lambda: now[0]), \
                mock.patch.object(selfprotect.statsig, "settling_at", lambda path: marks[0]), \
                mock.patch.object(selfprotect, "_watch_sig", lambda key: "cuentas"), \
                mock.patch.object(selfprotect, "_refresh_seen", lambda st: None), \
                mock.patch.object(selfprotect, "_try_handover", lambda st: None), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **k: asked.append(1) or dict(answer)):
            self.assertEqual((turns(10), turns(30)), (10, 6))          # 20 s en cada vuelta; después, un minuto: 6
            marks[0] = "b"                                             # el socket del gate es otro
            self.assertEqual((turns(10), turns(30)), (10, 6))
            for bad in ({"registered": False}, {"totp_wait": True}, {"started": None}):
                before = dict(answer)
                answer.update(bad)
                turns(5)                                               # como mucho a los 10 s se entera
                self.assertEqual(turns(30), 30, bad)
                answer.clear()
                answer.update(before)
                self.assertEqual((turns(10), turns(30)), (9, 6), bad)       # 20 s desde la última vez que algo faltaba

    def test_an_owner_is_confirmed_without_walking_the_lists(self):
        from arx.modules import pkgdb, provenance, tpmusers
        with tempfile.TemporaryDirectory() as d, mock.patch.object(pkgdb, "INFO_DIR", d), \
                mock.patch.dict(tpmusers._owner_mem, {}, clear=True), mock.patch.dict(tpmusers._list_mem, {}, clear=True), \
                mock.patch.dict(provenance._told, {"pkgs": {}}), mock.patch("arx.modules.statsig.settled", return_value=True), \
                mock.patch.object(provenance, "package_of", lambda p: None):
            with open(f"{d}/libtss2:arm64.list", "w") as f:
                f.write("/usr/bin/tpm-a\n")
            tpmusers._owner_mem["/usr/bin/tpm-a"] = "libtss2"
            self.assertEqual(tpmusers.owner_of("/usr/bin/tpm-a"), "libtss2:arm64")    # la de su arquitectura
            with mock.patch.object(tpmusers.glob, "glob", side_effect=AssertionError("sin recorrer")), \
                    mock.patch.object(tpmusers, "open", side_effect=AssertionError("sin leer"), create=True):
                self.assertEqual(tpmusers.owner_of("/usr/bin/tpm-a"), "libtss2:arm64")
            os.replace(f"{d}/libtss2:arm64.list", f"{d}/libtss2:amd64.list")
            self.assertEqual(tpmusers.owner_of("/usr/bin/tpm-a"), "libtss2:amd64")    # ahora, de otra
            with open(f"{d}/libtss2:amd64.list", "w") as f:
                f.write("/usr/bin/otro-nombre\n")
            self.assertIsNone(tpmusers.owner_of("/usr/bin/tpm-a"))


class ThePortsInPieces(unittest.TestCase):
    """La pasada por todos los puertos, repartida entre barridos."""

    def setUp(self):
        p = mock.patch.dict(rootcheck._state, {"ports_left": [], "ports_doubt": [], "ports_at": 0.0})
        p.start()
        self.addCleanup(p.stop)
        self.now, self.tried, self.taken, self.listed = 100.0, [], set(), {"tcp": {22}, "udp": set()}
        for p in (mock.patch.object(rootcheck, "_listed_ports", lambda root: self.listed),
                  mock.patch.object(rootcheck, "_binder", lambda proto, port: None),
                  mock.patch.dict(rootcheck._probe, {"active": False, "until": 0.0})):
            p.start()
            self.addCleanup(p.stop)

    def busy(self, proto, port):
        self.assertTrue(rootcheck._probe["active"])
        self.tried.append((proto, port))
        self.now += 0.0001
        return (proto, port) in self.taken

    def piece(self, wait=15.0):
        self.now += wait
        return rootcheck.ports_slice("/proc", self.busy, lambda: self.now)

    def test_every_port_once_and_never_long(self):
        with mock.patch.object(rootcheck, "_listed_ports", side_effect=AssertionError("sin leer la lista")):
            self.assertEqual(self.piece(), [])              # sin pasada empezada no se prueba nada
        rootcheck.start_ports()
        self.assertNotEqual(rootcheck._state["ports_left"], sorted(rootcheck._state["ports_left"]))      # en otro orden cada vez
        pieces = 0
        while rootcheck._state["ports_left"]:
            t = self.now + 15.0
            self.assertEqual(self.piece(), [])
            self.assertLess(self.now - t, rootcheck.PORTS_SLICE_S * 1.5)
            pieces += 1
        self.assertEqual(sorted(self.tried), [("tcp", p) for p in range(1, 65536) if p != 22] + [("udp", p) for p in range(1, 65536)])
        self.assertGreater(pieces, 50)
        self.assertNotEqual(self.tried[:300], [("tcp", p) for p in range(1, 301)])
        self.assertFalse(rootcheck._probe["active"])

    def test_a_pass_is_not_started_over_another(self):
        rootcheck.start_ports()
        self.piece()
        left = len(rootcheck._state["ports_left"])
        rootcheck.start_ports()
        self.assertEqual(len(rootcheck._state["ports_left"]), left)

    def test_what_nobody_lists_is_told_when_it_is_still_there(self):
        rootcheck._state["ports_left"] = [("tcp", 256)]
        self.taken = {("tcp", 300), ("tcp", 301), ("tcp", 302)}
        self.assertEqual(self.piece(), [])
        self.assertEqual(rootcheck._state["ports_doubt"], [("tcp", 300), ("tcp", 301), ("tcp", 302)])
        self.assertEqual(self.piece(0.5), [])               # aún no: podía estar abriéndose
        self.listed = {"tcp": {22, 301}, "udp": set()}      # uno ya sale en la lista, otro se cerró
        self.taken.discard(("tcp", 302))
        out = self.piece()
        self.assertEqual([(f["kind"], f["sev"], f["target"]) for f in out], [("rootkit_port", "crit", {"proto": "tcp", "port": 300})])
        self.assertEqual(self.piece(), [])

    def test_without_the_list_it_waits(self):
        rootcheck._state.update(ports_left=[("tcp", 256)], ports_doubt=[("tcp", 99)])
        self.listed = None
        self.assertEqual((self.piece(), self.tried), ([], []))
        self.assertEqual((rootcheck._state["ports_left"], rootcheck._state["ports_doubt"]), ([("tcp", 256)], [("tcp", 99)]))

    def test_the_sweep_does_a_piece(self):
        with mock.patch.multiple(rootcheck, check_taint=list, check_hooks=list, check_bpf=lambda **k: [], check_kernel_text=list,
                                 check_files=list, check_ports=mock.Mock(side_effect=AssertionError("entera, no"))), \
                mock.patch.dict(rootcheck._state, {"medium_at": 1e9, "deep_next": 50.0, "runs": {"light": 0, "medium": 0, "deep": 0}}), \
                mock.patch.object(rootcheck, "ports_slice", mock.Mock(return_value=["f"])) as piece:
            self.assertEqual(rootcheck.sweep(now=60.0), ["f"])
            self.assertEqual((len(rootcheck._state["ports_left"]), piece.call_count), (512, 1))
            self.assertEqual(rootcheck.sweep(now=61.0), ["f"])


if __name__ == "__main__":
    unittest.main()
