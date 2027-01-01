"""0.1.3: files in custody, the part of the gate: what is closed, who can work, the two signatures, the rooms, and what
turning the protection off asks for when there is something in custody."""
import contextlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import types
import unittest
from typing import NamedTuple
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts
from arx.modules import custody, selfprotect

H72 = custody.MATURE_S
SHA = "ab" * 32


def unit_of(rid, mode="room"):
    from arx.modules import custodyroom
    return custodyroom.unit_name(mode, rid)


class Holder(NamedTuple):
    pid: int
    comm: str
    uid: int


class Refused(OSError):
    def __init__(self, why):
        super().__init__(1, why)
        self.why = why


class FakeBook:
    """The kernel part, with the interface agreed for it."""

    def __init__(self):
        self.roots, self.readers, self.open, self.held, self.polled = [], {}, {}, [], []
        self.log, self.why, self.refuse_room, self.away, self.dev = [], None, None, {}, {}

    def ready(self):
        return self.why

    def set_roots(self, roots):
        if not roots:
            raise ValueError("release() is for the last one")
        self.roots = list(roots)
        self.log.append("roots")

    def absent(self):
        return self.away

    def device(self, i):
        return self.dev.get(i)

    def look(self):
        return dict(self.absent()), *(dict(getattr(self, what, dict)()) for what in ("moved", "notes"))

    def set_readers(self, readers):
        self.readers = {k: set(v) for k, v in readers.items()}

    def open_room(self, cg, root):
        if self.refuse_room:
            raise Refused(self.refuse_room)
        self.open[cg] = root

    def close_room(self, cg):
        self.open.pop(cg, None)

    def holders(self, _root):
        return self.held

    def poll(self):
        got, self.polled = self.polled, []
        return got

    def handover(self):
        self.log.append("handover")

    def release(self):
        self.roots, self.log = [], [*self.log, "release"]


class FakeBus:
    def __init__(self):
        self.units, self.started, self.stopped, self.prints, self.fail = {}, [], [], {}, False

    def start(self, unit, props):
        if self.fail:
            return False
        self.started.append(unit)
        self.units[unit] = {"ActiveState": "active", "ControlGroup": "/system.slice/" + unit, "pid": 0}
        return True

    def stop(self, unit):
        self.stopped.append(unit)
        self.units.pop(unit, None)
        return True

    def show(self, unit, _props):
        return self.units.get(unit) or {"ActiveState": "inactive", "ControlGroup": ""}

    def version(self):
        return 255

    @staticmethod
    def cgid(cg):
        return 1000 + sum(cg.encode())

    def main(self, unit):
        u = self.units.get(unit)
        return (u["pid"], self.cgid(u["ControlGroup"])) if u and u["pid"] else None

    def shell(self, unit):
        u = self.units.get(unit)
        return self.cgid(u["ControlGroup"] + "/room") if u else None

    def print_of(self, unit):
        return self.prints.get(unit)


def _photo(role, custodian=False, perms=None, pw="p"):
    perms = perms or {"operator": ["window"], "subadmin": ["window"], "admin": ["window", "configure", "accounts"],
                      "superadmin": ["window", "configure", "accounts", "maintain"]}[role]
    return {"role": role, "status": "active", "perms": perms, "custodian": custodian, "pw": pw, "keys": [], "seed": "s"}


class Keeper:
    """What a desk uses of the gate."""

    def __init__(self, photos=None):
        self.auth, self.state_lock, self.events, self.grants = {}, threading.RLock(), [], {}
        self.accts = {"accounts": photos if photos is not None else {
            "opi": _photo("operator"), "ana": _photo("admin"), "luis": _photo("admin"), "sara": _photo("superadmin"),
            "cus": _photo("operator", True), "cid": _photo("operator", True)}, "secrets": {}}
        self.clock, self.saved, self._tl = 1000.0, 0, types.SimpleNamespace()
        self._auth_recheck, self.auth_seal = None, "tpm"

    def _seen_now(self):
        return ("e1", self.clock)

    def _event(self, action, **extra):
        self.events.append({"action": action, "at": time.time(), **extra})

    def _persist_auth(self):
        self.saved += 1

    def _grant(self, tok, _pid):
        return self.grants.get(tok)

    def said(self, action):
        return [e for e in self.events if e["action"] == "custody_" + action]


# the login session of each person: (loginuid, session)
SES = {"opi": (1001, 1), "ana": (1002, 2), "luis": (1003, 3), "sara": (1004, 4), "cus": (1005, 5), "cid": (1006, 6)}
PID = {n: 100 + i for i, n in enumerate(SES)}


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = os.path.realpath(t.name)
        self.run_dir = os.path.join(self.dir, "run")
        self.path = os.path.join(self.dir, "motor")
        os.makedirs(self.run_dir)
        os.makedirs(self.path + "/sub")
        with open(self.path + "/a.c", "w", encoding="utf-8", newline="\n") as f:
            f.write("int main;\n")
        self.ident = dict((PID[n], SES[n]) for n in SES)
        for p in (mock.patch.dict(custody._known, at=float("-inf"), roots=[], own=None),
                  mock.patch.object(selfprotect, "SOCK", os.path.join(self.run_dir, "gate.sock")),
                  mock.patch.object(selfprotect, "_session_of", lambda pid, *_a: self.ident.get(pid)),
                  mock.patch.object(selfprotect, "_stat", lambda pid: (1, 7000 + pid)),
                  mock.patch.object(selfprotect, "is_service", lambda pid: pid == 77),
                  mock.patch.object(custody, "_refused", lambda _p: None),
                  mock.patch.object(custody.Desk, "_run", lambda _self: None)):
            p.start()
            self.addCleanup(p.stop)
        self.k, self.book, self.bus = Keeper(), FakeBook(), FakeBus()
        self.desk = self.new_desk()
        self.desk.look()
        self.k.clock += H72 + 1                 # everybody has been as they are for more than 72 hours
        self.k.events.clear()

    def new_desk(self):
        return custody.Desk(self.k, make_book=lambda _k: self.book, bus=self.bus)

    def ask(self, who, op, perm, act, full=True, **req):
        tok = f"t{len(self.k.grants)}"
        self.k.grants[tok] = {"account": who, "perm": perm, "op": accounts._slug(act), "full": full}
        return self.desk.answer(op, {**req, "grant": tok}, PID[who])

    def add(self, who="ana", path=None, roles=(), names=()):
        path = path or self.path
        roles, names = custody.who_list(list(roles), list(names))
        return self.ask(who, "custody_add", "configure", custody.action("add", path, roles, names), path=path, roles=roles,
                        accounts=names)

    def sign(self, who, rid, yes=True, sha=None):
        sha = sha if sha is not None else self.desk._req(rid)["sha"]
        return self.ask(who, "custody_sign", "accounts", custody.sign_action(rid, sha, yes), id=rid, yes=yes, sha=sha)

    def remove(self, who="ana"):
        return self.ask(who, "custody_remove", "configure", custody.action("remove", self.path), path=self.path)

    def ok(self, r):
        self.assertTrue(r.get("ok"), r)
        return r

    def no(self, r, why):
        self.assertFalse(r.get("ok"), r)
        self.assertEqual(r["why"], why, r)
        self.assertNotIn("{", custody.error_text(r))
        return r


class SinNadaEnCustodia(Base):
    """With nothing in custody nothing of this exists."""

    def test_nada_que_pedir(self):
        for kind in custody.WINDOWED:
            self.assertIsNone(self.desk.need(kind, None, None))
            self.assertIsNone(self.desk.need(kind, "opi", 1))
        self.desk.tick()
        self.desk.start()
        self.desk.leave(True)
        self.assertEqual(self.book.log, [])
        self.assertEqual(self.k.events, [])
        self.assertFalse(os.listdir(self.run_dir))

    def test_covers_sin_preguntar_a_nadie(self):
        with mock.patch.object(selfprotect, "ask_gate", side_effect=AssertionError):
            self.assertFalse(custody.covers(self.path))


class Poner(Base):
    def test_cierra_y_dice_quien_puede(self):
        r = self.ok(self.add())
        self.assertEqual(r["wait"], 0)
        self.assertEqual([x.path for x in self.book.roots], [self.path])
        self.assertTrue(self.desk.armed)
        self.assertTrue(os.path.exists(os.path.join(self.run_dir, custody.HINT)))
        self.assertEqual(self.k.said("add")[0]["account"], "ana")
        got = self.desk.answer("custody_list", {}, 1)
        self.assertEqual((got["roots"][0]["path"], got["armed"], got["trusted"]), (self.path, True, True))
        self.assertEqual(got["roots"][0]["roles"], list(custody.ROLES))

    def test_los_roles_que_ya_tienen_quien_firme(self):
        sara, ana, eva = _photo("superadmin"), _photo("admin"), _photo("admin")
        opi, cus = _photo("operator"), _photo("operator", True)
        for photos, roles in (({"sara": sara, "ana": ana, "opi": opi, "cus": cus}, ["operator", "subadmin", "admin"]),
                              ({"sara": sara, "ana": ana, "eva": eva, "opi": opi}, ["operator", "subadmin"]),
                              ({"sara": sara, "cus": cus, "cos": _photo("subadmin", True)}, list(custody.ROLES)),
                              ({"sara": sara}, list(custody.ROLES)), ({}, list(custody.ROLES))):
            with self.subTest(photos=list(photos)):
                self.assertEqual(custody.able(photos), roles)

    def test_un_pase_que_no_es_para_eso(self):
        roles, names = custody.who_list([], [])
        for act, perm, full in ((custody.action("add", "/otra", roles, names), "configure", True),
                                (custody.action("add", self.path, roles, names), "window", True),
                                (custody.action("add", self.path, roles, names), "configure", False)):
            self.no(self.ask("ana", "custody_add", perm, act, full, path=self.path, roles=roles, accounts=names), "grant")
        self.assertFalse(self.desk.active())

    def test_sin_dos_firmantes_no_se_pone(self):
        for photos, sin in (({"sara": _photo("superadmin"), "opi": _photo("operator")}, "superadmin"),
                            ({"sara": _photo("superadmin"), "ana": _photo("admin"), "opi": _photo("operator"),
                              "cus": _photo("operator", True)}, "superadmin")):
            self.k.accts["accounts"] = photos
            r = self.no(self.add("sara"), "signers")
            self.assertIn("arx account custodian", custody.error_text(r))
            self.assertEqual(r["lacking"]["role"], sin)
        # only the operators work in it: the superadmin and a custodian are enough for the admin who asks to take it back
        self.k.accts["accounts"] = {"sara": _photo("superadmin"), "ana": _photo("admin"), "opi": _photo("operator")}
        self.assertEqual(self.no(self.add("sara", roles=["operator"]), "signers")["lacking"], {"remove": True})
        self.k.accts["accounts"]["cus"] = _photo("operator", True)
        self.ok(self.add("sara", roles=["operator"]))

    def test_lo_que_sigue_abierto_no_se_cierra_a_medias(self):
        self.book.held = [Holder(55, "vim", 1001)]
        r = self.no(self.add(), "held")
        self.assertIn("vim", custody.error_text(r))
        self.assertFalse(self.desk.active())
        self.assertIn("release", self.book.log)
        self.assertFalse(os.path.exists(os.path.join(self.run_dir, custody.HINT)))

    def test_lo_que_no_puede_estar(self):
        self.no(self.add(path="relativo"), "path")
        self.no(self.add(path=self.dir + "/no"), "path")
        os.symlink(self.path, self.dir + "/enlace")
        self.no(self.add(path=self.dir + "/enlace"), "link")
        os.link(self.path + "/a.c", self.dir + "/fuera.c")
        self.no(self.add(), "links")
        self.no(self.add(path=self.path + "/a.c"), "links")
        os.unlink(self.dir + "/fuera.c")
        with mock.patch.object(custody, "_held", lambda path: "/srv/disco.img"):
            got = self.add()
            self.no(got, "image")
            self.assertIn("/srv/disco.img", custody.error_text(got))
        self.no(self.add(names=["nadie"]), "who")
        self.book.why = "falta x"
        self.assertIn("falta x", custody.error_text(self.no(self.add(), "ready")))
        self.book.why = None
        self.ok(self.add())
        self.no(self.add(path=self.path + "/sub"), "already")
        self.no(self.add(path=self.dir), "already")

    def test_un_enlace_dentro_no_estorba(self):
        os.link(self.path + "/a.c", self.path + "/sub/b.c")
        self.ok(self.add())

    def test_hondo(self):
        p = self.path
        for _ in range(49):
            p += "/d"
        os.makedirs(p)
        self.no(self.add(), "deep")
        self.assertFalse(self.desk.active())

    def test_lo_que_el_nucleo_no_cierra_no_se_queda(self):
        self.book.away = {1: "not on this file system"}
        r = self.no(self.add(), "place")
        self.assertIn("not on this file system", custody.error_text(r))
        self.assertFalse(self.desk.active())
        self.assertEqual(self.book.log[-1], "release")

    def test_en_btrfs_se_pregunta_antes_de_cerrarla(self):
        self.book.copies_of = mock.Mock(side_effect=OSError(17, "es la copia de otra"))
        r = self.no(self.add(), "place")
        self.assertIn("es la copia de otra", custody.error_text(r))
        self.assertFalse(self.desk.active())
        self.assertEqual([x for x in self.book.log if x != "release"], [])
        self.book.copies_of = mock.Mock(return_value=[f"copias/{n}" for n in range(30)])
        r = self.ok(self.add())
        self.assertEqual((len(r["copies"]), r["ncopies"]), (20, 30))

    def test_sin_comprobar_el_estado_no_se_pone_ni_se_firma(self):
        self.k._auth_recheck = object()
        self.no(self.add(), "unverified")


class PonerMientrasSeMira(Base):
    """The round of the gate runs while an `add` is half way, and that `add` ends up refused."""

    def setUp(self):
        super().setUp()
        self.other = os.path.join(self.dir, "otra")
        os.makedirs(self.other)

    def round(self):
        if threading.current_thread() is not threading.main_thread():
            return                                # the round itself got as far as the kernel part
        err = []

        def go():
            try:
                self.desk._next_arm = float("-inf")
                self.desk.tick()
            except BaseException as e:  # noqa: BLE001 - it is raised again in the test
                err.append(e)
        th = threading.Thread(target=go)
        th.start()
        th.join(20)
        self.assertFalse(th.is_alive())
        self.assertEqual(err, [])

    def quiet(self):
        self.assertEqual([e for what in ("unarmed", "absent", "moved") for e in self.k.said(what)], [])

    def test_the_first_folder_is_refused_by_the_kernel(self):
        def refuse(_roots):
            self.round()
            raise OSError("no space")
        with mock.patch.object(self.book, "set_roots", refuse):
            self.assertFalse(self.add().get("ok"))
        self.round()
        self.quiet()
        self.assertEqual(self.desk.roots(), [])

    def not_closed(self, which):
        real = self.book.set_roots

        def closes(roots):
            real(roots)
            self.book.away = {r.id: "not closed" for r in which(roots)}
            self.round()
        return mock.patch.object(self.book, "set_roots", closes)

    def test_the_first_folder_is_not_closed(self):
        with self.not_closed(lambda roots: roots):
            self.no(self.add(), "place")
        self.book.away = {}
        self.round()
        self.quiet()
        self.ok(self.add())

    def test_a_second_folder_is_not_closed_and_the_first_one_is_still_told(self):
        self.ok(self.add())
        first = self.desk.roots()[0]["id"]
        self.k.events.clear()
        with self.not_closed(lambda roots: roots):
            self.no(self.add(path=self.other), "place")
        self.assertEqual([e["path"] for e in self.k.said("absent")], [self.path])
        self.assertEqual([r["id"] for r in self.desk.roots()], [first])

    def test_nothing_is_written_once_it_left(self):
        self.ok(self.add())
        self.desk.leave(True)
        log = list(self.book.log)
        with self.assertRaises(custody.Leaving):
            self.desk._apply()
        self.assertFalse(self.desk._arm())
        self.assertEqual((self.book.log, self.k.said("unarmed")), (log, []))

    def test_this_process_is_the_gate(self):
        self.ok(self.add())
        custody._known.update(own=None, roots=[], at=float("-inf"))
        self.desk.mine()
        with mock.patch.object(selfprotect, "ask_gate", side_effect=AssertionError("it asks itself")):
            self.assertTrue(custody.covers(self.path + "/a.c"))


class Reinicio(Base):
    def test_el_gate_que_arranca_lo_cierra_otra_vez(self):
        self.ok(self.add())
        self.desk.leave(False)
        self.assertEqual(self.book.log[-1], "handover")
        self.book = FakeBook()
        self.desk = self.new_desk()
        self.desk.start()
        self.assertEqual([x.path for x in self.book.roots], [self.path])
        self.assertTrue(self.desk.armed)

    def test_si_no_puede_lo_dice_y_no_abre_nada(self):
        self.ok(self.add())
        self.book = FakeBook()
        self.book.why = "el kernel no deja"
        self.desk = self.new_desk()
        self.desk.start()
        self.assertFalse(self.desk.armed)
        self.assertEqual(self.k.said("unarmed"), [])           # just started: the gate has not taken its own set yet
        self.desk._calm_until = self.desk._next_arm = 0
        self.desk.tick()
        self.assertEqual(len(self.k.said("unarmed")), 1)
        self.no(self.ask("opi", "custody_open", "window", custody.action("work", self.path), path=self.path), "unarmed")
        self.desk._next_arm = 0
        self.desk.tick()
        self.assertEqual(len(self.k.said("unarmed")), 1)       # said once
        self.book.why, self.desk._next_arm = None, 0
        self.desk.tick()
        self.assertTrue(self.desk.armed)

    def test_what_closes_a_moment_after_starting_is_not_told(self):
        self.ok(self.add())
        self.book = FakeBook()
        self.book.why = "not yet"
        self.desk = self.new_desk()
        self.desk.start()
        self.assertLessEqual(self.desk._next_arm - time.monotonic(), custody.ARM_AGAIN_S)
        self.book.why, self.desk._next_arm = None, 0
        self.desk.tick()
        self.assertTrue(self.desk.armed)
        self.assertEqual(self.k.said("unarmed"), [])
        self.book.why = "later"                                # well after starting: at once
        self.desk._arm()
        self.assertEqual(len(self.k.said("unarmed")), 1)

    def test_un_add_sin_terminar_no_queda(self):
        self.ok(self.add())
        self.desk.roots()[0]["new"] = True
        self.book = FakeBook()
        self.desk = self.new_desk()
        self.desk.start()
        self.assertFalse(self.desk.active())

    def test_which_disk_it_is_stays_in_the_record_and_goes_back_to_the_kernel_part(self):
        self.book.disks = lambda: {1: "uuid-1"}
        self.ok(self.add())
        self.assertEqual(self.k.auth["custody"]["roots"][0]["fs"], "uuid-1")
        for good in (True, False):                          # also from a state not checked yet
            kept = json.loads(json.dumps(custody.from_disk(self.k.auth["custody"], good)))
            self.assertEqual(custody._root_of(kept["roots"][0]).fs, "uuid-1")
        self.k.auth["custody"] = kept
        self.book = FakeBook()
        self.desk = self.new_desk()
        self.desk.start()
        self.assertEqual([r.fs for r in self.book.roots], ["uuid-1"])

    def test_del_disco(self):
        self.ok(self.add())
        kept = custody.from_disk(self.k.auth["custody"], True)
        self.assertEqual(kept["roots"], self.k.auth["custody"]["roots"])
        # not checked yet: only what stays closed; no signature, reader or time counts
        self.k.auth["custody"]["readers"] = [{"unit": "x.service", "root": 1, "print": "p"}]
        some = custody.from_disk(self.k.auth["custody"], False)
        self.assertEqual(some["roots"][0]["path"], self.path)
        self.assertFalse(some.get("readers"))
        self.assertFalse(some.get("acc"))
        self.assertIsNone(custody.from_disk("x", True))


class Firmas(Base):
    def setUp(self):
        super().setUp()
        self.ok(self.add())

    def test_dos_personas_por_encima(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.no(self.sign("ana", rid), "own")
        self.no(self.sign("luis", rid), "not_above")       # another admin is not above
        self.no(self.sign("opi", rid), "not_above")
        self.assertEqual(self.ok(self.sign("sara", rid))["state"], "waiting")
        self.no(self.sign("sara", rid), "signed")
        self.assertTrue(self.desk.active())
        self.assertEqual(self.ok(self.sign("cus", rid))["state"], "done")
        self.assertFalse(self.desk.active())
        self.assertEqual(self.book.log[-1], "release")
        self.assertEqual(self.k.said("remove")[0]["signers"], ["sara", "cus"])

    def test_quien_firma_a_quien(self):
        ph = self.k.accts["accounts"]
        self.assertEqual(sorted(custody.signers(ph, "opi", "operator")), ["ana", "cid", "cus", "luis", "sara"])
        self.assertEqual(sorted(custody.signers(ph, "ana", "admin")), ["cid", "cus", "sara"])
        self.assertEqual(sorted(custody.signers(ph, "sara", "superadmin")), ["cid", "cus"])
        ph["cus"]["status"] = "locked"
        self.assertEqual(custody.signers(ph, "sara", "superadmin"), ["cid"])

    def test_la_misma_sesion_no(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.ident[PID["sara"]] = (1004, SES["ana"][1])
        self.no(self.sign("sara", rid), "same_session")

    def test_treinta_minutos(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.ok(self.sign("sara", rid))
        self.k.clock += custody.SIGN_S + 1
        self.no(self.sign("cus", rid), "state")
        self.assertTrue(self.desk.active())
        self.assertEqual(len(self.k.said("expired")), 1)

    def test_lo_que_no_se_enseno(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.no(self.sign("sara", rid, sha="0" * 64), "changed")

    def test_denegar(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.no(self.sign("luis", rid, yes=False), "not_above")
        self.assertEqual(self.ok(self.sign("cus", rid, yes=False))["state"], "denied")
        self.no(self.sign("sara", rid), "state")
        rid = self.ok(self.remove("ana"))["id"]                # whoever asks can take it back
        self.assertEqual(self.ok(self.sign("ana", rid, yes=False))["state"], "denied")

    def test_72_horas_sin_cambios(self):
        rid = self.ok(self.remove("ana"))["id"]
        for field, value in (("role", "superadmin"), ("custodian", False), ("pw", "otra"), ("keys", [{"id": "k", "blob": "b"}]),
                             ("seed", "otra")):
            with self.subTest(field):
                self.k.events.clear()
                self.k.accts["accounts"]["cus"] = {**_photo("operator", True), field: value}
                self.desk.look()
                self.assertEqual(self.desk.wait_of("cus"), H72)
                self.assertEqual(self.k.said("signer")[0]["account"], "cus")       # everybody is told
                self.k.clock += H72 - 60
                self.assertGreater(self.desk.wait_of("cus"), 0)
                self.k.clock += 61
                self.assertEqual(self.desk.wait_of("cus"), 0)
        self.k.accts["accounts"]["cus"] = _photo("operator", True, pw="nueva")
        rid = self.ok(self.remove("ana"))["id"]
        r = self.no(self.sign("cus", rid), "young")
        self.assertIn("72", custody.error_text(r))

    def test_el_autenticador_nuevo_tambien(self):
        self.k.accts = {**self.k.accts, "secrets": {"cus": "x1"}}
        self.desk.look()
        self.assertEqual(self.desk.wait_of("cus"), H72)

    def test_la_misma_clave_con_mas_coste_no(self):
        self.k.auth["rehash"] = {"cus": "p2"}
        self.k.accts["accounts"]["cus"]["pw"] = "p2"
        self.desk.look()
        self.assertEqual(self.desk.wait_of("cus"), 0)

    def test_una_firma_de_quien_cambia_despues_no_cuenta(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.ok(self.sign("sara", rid))
        self.k.accts["accounts"]["sara"] = {**_photo("superadmin"), "pw": "otra"}
        self.assertEqual(self.ok(self.sign("cus", rid))["state"], "waiting")
        self.assertEqual(self.ok(self.sign("cid", rid))["state"], "done")

    def test_sin_reloj_se_cuenta_desde_ahora(self):
        self.k._seen_now = lambda: ("e2", 5.0)
        self.desk.look()
        self.assertEqual(self.desk.wait_of("sara"), H72)

    def test_camino_de_recuperacion(self):
        """The superadmin alone, with no custodians left: marks two, waits, and they sign."""
        self.k.accts["accounts"] = {"sara": _photo("superadmin"), "opi": _photo("operator"), "eva": _photo("operator")}
        SES.update(eva=(1009, 9))
        PID.update(eva=199)
        self.ident[199] = (1009, 9)
        self.addCleanup(lambda: (SES.pop("eva"), PID.pop("eva")))
        self.desk.look()
        self.assertTrue(self.desk.answer("custody_list", {}, 1)["roots"][0]["lacking"])
        self.k.accts["accounts"] = {"sara": _photo("superadmin"), "opi": _photo("operator", True), "eva": _photo("operator", True)}
        self.desk.look()
        self.k.clock += H72 + 1
        rid = self.ok(self.remove("sara"))["id"]
        self.ok(self.sign("opi", rid))
        self.assertEqual(self.ok(self.sign("eva", rid))["state"], "done")
        self.assertFalse(self.desk.active())

    def test_si_el_nucleo_no_lo_suelta_sigue_anotado(self):
        rid = self.ok(self.remove("ana"))["id"]
        self.ok(self.sign("sara", rid))
        with mock.patch.object(self.book, "release", side_effect=Refused("no se pudo")):
            r = self.ok(self.sign("cus", rid))
        self.assertEqual((r["state"], r["detail"]), ("failed", "no se pudo"))
        self.assertTrue(self.desk.active())


class CambioTerminado(Base):
    def test_who_waits_for_its_turn_sees_it_done(self):
        self.ok(self.add())
        rid = self.ok(self.remove())["id"]
        seen, real = [], self.desk.work

        class Turn:
            def acquire(self, *a, **k):
                return real.acquire(*a, **k)

            def release(_self):
                seen.append(self.desk._req(rid)["state"])
                real.release()

            __enter__ = acquire

            def __exit__(self, *_a):
                self.release()
        self.desk.work = Turn()
        for who in ("cus", "cid"):
            self.ok(self.sign(who, rid))
        self.assertEqual(seen[-1:], ["done"])


class ElGateSeVaAMedias(Base):
    """The gate leaves in the middle of a change: the next one finishes it or lets it go."""

    def next_gate(self):
        self.desk._left = True
        self.desk = self.new_desk()
        self.desk.start()

    def test_what_was_signed_is_done_by_the_next_gate(self):
        self.ok(self.add())
        rid = self.ok(self.remove())["id"]
        self.ok(self.sign("cus", rid))
        real = self.desk._end_rooms

        def leaves(root):
            real(root)
            self.desk._left = True
        with mock.patch.object(self.desk, "_end_rooms", leaves):
            self.ok(self.sign("cid", rid))
        self.assertEqual(self.desk._req(rid)["state"], "approved")
        self.assertEqual(([r["path"] for r in self.desk.roots()], self.k.said("remove")), ([self.path], []))
        self.next_gate()
        self.desk.round()
        self.assertEqual((self.desk._req(rid)["state"], self.desk.roots(), self.book.roots), ("done", [], []))
        self.assertEqual(len(self.k.said("remove")), 1)

    def test_an_add_that_did_not_finish_is_refused_and_let_go(self):
        for step in ("_copies", "_away", "holders"):      # before closing it, once closed, and when it is taken back
            with self.subTest(step):
                of = self.book if step == "holders" else self.desk
                real = getattr(of, step)

                def leaves(*a, _real=real, _step=step, **k):
                    self.desk._left = True
                    return [Holder(55, "vim", 1001)] if _step == "holders" else _real(*a, **k)
                with mock.patch.object(of, step, leaves):
                    self.no(self.add(), "held" if step == "holders" else "kernel")
                self.next_gate()
                self.assertEqual((self.desk.roots(), self.book.roots, self.k.said("add")), ([], [], []))


class Apagar(Base):
    """Turning the protection off, the gate off, uninstalling and going back: two signatures, and then the same command."""

    def setUp(self):
        super().setUp()
        self.ok(self.add())

    def test_ida_y_vuelta(self):
        for kind, detail in (("protect-off", {}), ("gate-off", {}), ("uninstall", {}), ("downgrade", {"to": "0.1.2"})):
            with self.subTest(kind):
                no = self.desk.need(kind, "sara", PID["sara"], detail)
                self.assertEqual((no["why"], no["signs"]), ("custody", 0))
                self.assertIn("arx custody approve " + no["id"], custody.hold_text(no))
                again = self.desk.need(kind, "sara", PID["sara"], detail)
                self.assertEqual(again["id"], no["id"])             # it is not asked for twice
                self.ok(self.sign("cus", no["id"]))
                self.assertIsNotNone(self.desk.need(kind, "sara", PID["sara"], detail))
                self.assertEqual(self.ok(self.sign("cid", no["id"]))["state"], "approved")
                self.assertIsNone(self.desk.need(kind, "sara", PID["sara"], detail))
                self.assertIsNotNone(self.desk.need(kind, "ana", PID["ana"], detail))      # only for whoever asked
                self.desk.spend(kind, "sara", detail)
                self.assertIsNotNone(self.desk.need(kind, "sara", PID["sara"], detail))    # and once

    def test_lo_firmado_vale_quince_minutos(self):
        no = self.desk.need("gate-off", "sara", PID["sara"])
        self.ok(self.sign("cus", no["id"]))
        self.ok(self.sign("cid", no["id"]))
        self.k.clock += custody.USE_S + 1
        self.assertIsNotNone(self.desk.need("gate-off", "sara", PID["sara"]))

    def test_sin_cuenta_o_sin_comprobar(self):
        self.assertEqual(self.desk.need("gate-off", None, 1)["detail"], "account")
        self.k.auth_seal = "unavailable"
        self.assertEqual(self.desk.need("gate-off", "sara", PID["sara"])["detail"], "unverified")
        for d in ("account", "unverified", "session", "full"):
            self.assertNotIn("{", custody.hold_text({"why": "custody", "detail": d}))

    def test_se_suelta_solo_al_desinstalar_firmado(self):
        self.desk.leave(True)
        self.assertEqual(self.book.log[-1], "handover")
        self.desk = self.new_desk()
        self.desk.start()
        no = self.desk.need("uninstall", "sara", PID["sara"], {})
        self.ok(self.sign("cus", no["id"]))
        self.ok(self.sign("cid", no["id"]))
        self.desk.spend("uninstall", "sara", {})
        self.desk.leave(True)
        self.assertEqual(self.book.log[-1], "release")

    def test_que_apaga_una_configuracion(self):
        on = {"protect": {"enabled": True}, "gate": {"mode": "prevent"}}
        self.assertEqual(custody.turned_off(on, on), [])
        self.assertEqual({k for _k, k in custody.turned_off(on, {"protect": {"enabled": False}, "gate": {"mode": "off"}})},
                         {"protect-off", "gate-off"})
        self.assertEqual(custody.turned_off({"gate": {"mode": "off"}}, {"gate": {"mode": "prevent"}}), [])
        self.assertEqual(custody.turned_off(on, {**on, "modules": {"guard": "observe"}}), [("modules.guard", "modules-off")])
        self.assertEqual(custody.turned_off({**on, "modules": {"guard": "off"}}, on), [])

    def test_presupuesto(self):
        def budget(hour, day):
            return self.ask("ana", "custody_budget", "configure", custody.action("budget", hour, day), hour=hour, day=day)
        m = custody.MIB
        rid = self.ok(budget(2 * m, None))["id"]
        self.assertEqual(self.desk.limits()["hour"], m)
        self.ok(self.sign("sara", rid))
        self.ok(self.sign("cus", rid))
        self.assertEqual(self.desk.limits(), {"hour": 2 * m, "day": 4 * m})
        self.assertEqual(self.ok(budget(m, None))["limits"]["hour"], m)      # lowering it is at once
        self.no(budget(0, None), "budget")
        self.no(budget(9 * m, 8 * m), "budget")


class Lectores(Base):
    def setUp(self):
        super().setUp()
        self.ok(self.add())
        self.bus.prints["arc.service"] = "f1"
        self.bus.units["arc.service"] = {"ActiveState": "active", "ControlGroup": "/system.slice/arc.service", "pid": 5}

    def reader(self, on=True, unit="arc.service"):
        return self.ask("ana", "custody_reader", "configure", custody.action("reader", unit, self.path, on), unit=unit,
                        path=self.path, on=on)

    def signed(self, rid):
        self.ok(self.sign("sara", rid))
        self.assertEqual(self.ok(self.sign("cus", rid))["state"], "done")

    def test_de_punta_a_punta(self):
        rid = self.ok(self.reader())["id"]
        self.assertEqual(self.book.readers, {})
        self.signed(rid)
        cg = FakeBus.cgid("/system.slice/arc.service")
        self.assertEqual(self.book.readers, {cg: {1}})
        self.no(self.reader(), "reader_already")
        self.bus.units["arc.service"]["ControlGroup"] = "/system.slice/arc.service.2"       # restarted
        self.desk._refresh_readers()
        self.assertEqual(list(self.book.readers), [FakeBus.cgid("/system.slice/arc.service.2")])
        self.bus.prints["arc.service"] = "f2"                                                 # now it runs something else
        self.bus.units["arc.service"]["ControlGroup"] = "/system.slice/arc.service"
        self.desk._refresh_readers()
        self.assertEqual(self.book.readers, {})
        self.assertEqual(len(self.k.said("reader_changed")), 1)
        self.signed(self.ok(self.reader(False))["id"])
        self.assertEqual(self.k.auth["custody"]["readers"], [])

    def test_mirar_los_lectores_no_detiene_al_gate(self):
        """A request and the patrol look at the readers at once. Neither holds the lock of the state meanwhile."""
        from arx.modules import selfprotect
        self.signed(self.ok(self.reader())["id"])
        gate = types.SimpleNamespace(desk=self.desk, state_lock=self.desk.lock, _down_pid=None)
        gate._dispatch = lambda op, req, pid: selfprotect.Keeper._dispatch(gate, op, req, pid)
        gate.accts, looking, go_on, said, show = self.k.accts, threading.Event(), threading.Event(), [], self.bus.show

        def slow(unit, props):
            looking.set()
            go_on.wait(10)
            return show(unit, props)

        def request():
            selfprotect.Keeper._answer(gate, types.SimpleNamespace(sendall=lambda b: said.append(json.loads(b))),
                                       {"op": "custody_ready", "unit": "arc.service"}, 5)

        with mock.patch.object(self.bus, "show", slow):
            patrol, asked = (threading.Thread(target=f, daemon=True) for f in (self.desk._refresh_readers, request))
            patrol.start()
            self.assertTrue(looking.wait(10))
            asked.start()
            asked.join(0.3)                       # it waits for the patrol
            free = self.desk.lock.acquire(timeout=5)
            if free:
                self.desk.lock.release()
            go_on.set()
            patrol.join(5), asked.join(5)
        self.assertTrue(free)
        self.assertEqual([patrol.is_alive(), asked.is_alive()], [False, False])
        self.assertTrue(said[0]["reader"])

    def test_quien_no_puede_ser(self):
        self.no(self.reader(unit="sshd.service"), "unit")
        self.no(self.reader(unit="x.socket"), "unit")
        self.no(self.reader(unit="nada.service"), "unit_unknown")
        self.no(self.reader(False), "not_reader")


class Salas(Base):
    def setUp(self):
        super().setUp()
        self.ok(self.add(roles=["operator"]))

    def open(self, who="opi"):
        return self.ask(who, "custody_open", "window", custody.action("work", self.path), path=self.path)

    def join(self, rid, what="room", pid=900):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        self.k._tl.peer = (pid, 0, a)
        with mock.patch.object(selfprotect, "_peer_pid", return_value=pid):
            r = self.desk.answer("custody_join", {"id": rid, "what": what}, pid)
        link = self.desk.links.get(rid)
        if link is not None:
            self.addCleanup(link.close)
        return r, b

    def opened(self, who="opi"):
        rid = self.ok(self.open(who))["id"]
        self.bus.units[unit_of(rid)]["pid"] = 900
        r, b = self.join(rid)
        self.ok(r)
        self.desk._room_said(self.desk.links[rid], {"ready": 1})
        return rid, r, b

    def test_the_units_it_asked_for_are_known_also_after_they_end(self):
        rid, _r, _b = self.opened()
        (row,) = self.k.auth["custody"]["ran"]
        self.assertEqual((row["unit"], row["what"], row["auid"], row["pid"]), (unit_of(rid), "room", SES["opi"][0], 900))
        first = row["joined"] = row["joined"] - 100
        self.join(rid)                                         # the same process, connecting again
        self.assertEqual(row["joined"], first)
        self.assertEqual(self.ok(self.desk.answer("custody_list", {}, PID["ana"]))["ran"], [row])
        self.assertEqual(custody.from_disk(self.k.auth["custody"], True)["ran"], [row])
        self.assertFalse((custody.from_disk(self.k.auth["custody"], False) or {}).get("ran"))

    def test_only_so_many_are_remembered_and_never_without_the_live_ones(self):
        rid, _r, _b = self.opened()
        for i in range(custody.RAN_MAX + 9):
            self.desk._ran(f"arx-custody-old{i}.service", "room", 1001)
        rows = [x["unit"] for x in self.k.auth["custody"]["ran"]]
        self.assertIn(unit_of(rid), rows)
        self.assertNotIn("arx-custody-old0.service", rows)
        self.assertIn(f"arx-custody-old{custody.RAN_MAX + 8}.service", rows)
        self.assertLessEqual(len(rows), custody.RAN_MAX + 2)

    def test_quien_entra(self):
        self.no(self.open("ana"), "not_yours")
        self.ident[PID["opi"]] = (0, 1)
        self.no(self.open(), "root")
        self.ident[PID["opi"]] = SES["opi"]
        self.ok(self.open())
        self.ok(self.open())
        self.ok(self.open())
        self.no(self.open(), "rooms")
        self.bus.fail = True

    def test_abre_cuenta_y_cierra(self):
        rid, r, b = self.opened()
        self.assertEqual((r["uid"], r["root"], r["again"], r["cli"]), (1001, self.path, False, [PID["opi"], 7000 + PID["opi"]]))
        cg = self.bus.shell(unit_of(rid))
        self.assertEqual(self.book.open, {cg: 1})
        link = self.desk.links[rid]
        self.desk._room_said(link, {"lease": 1 << 30, "programs": ["/usr/bin/gcc"], "files": [self.path + "/a.c", 7]})
        self.desk._room_said(link, {"done": 1, "unused": 1000})
        self.assertEqual(self.book.open, {})
        self.assertIn(unit_of(rid), self.bus.stopped)
        e = self.k.said("room_close")[0]
        self.assertEqual((e["seen"], e["programs"], e["files"]), (custody.LEASE - 1000, ["/usr/bin/gcc"], [self.path + "/a.c"]))
        self.assertIn(b"lease", b.recv(4096))

    def test_solo_entra_el_proceso_de_su_unidad(self):
        rid = self.ok(self.open())["id"]
        self.bus.units[unit_of(rid)]["pid"] = 900
        self.no(self.join(rid, pid=901)[0], "unit")
        self.no(self.join("ffffff")[0], "unit")
        self.no(self.join("../x")[0], "none")

    def test_si_el_nucleo_no_la_abre_se_cierra(self):
        rid = self.ok(self.open())["id"]
        self.bus.units[unit_of(rid)]["pid"] = 900
        self.book.refuse_room = "no"
        self.ok(self.join(rid)[0])
        self.desk._room_said(self.desk.links[rid], {"ready": 1})
        self.assertEqual(self.k.auth["custody"]["rooms"], [])
        self.assertEqual(self.k.said("room_failed")[0]["why"], "refused")

    def test_tras_reiniciar_el_gate_la_misma_sala_vuelve(self):
        rid, _r, _b = self.opened()
        self.desk = self.new_desk()
        self.desk.start()
        self.desk.round()
        self.assertEqual(len(self.k.auth["custody"]["rooms"]), 1)      # it has a minute
        r, _b = self.join(rid)
        self.assertTrue(self.ok(r)["again"])
        self.assertTrue(self.desk.links[rid].open)
        self.no(self.join(rid, pid=901)[0], "unit")

    def test_tras_reiniciar_el_gate_la_que_no_vuelve_se_cierra(self):
        rid, _r, _b = self.opened()
        self.desk = self.new_desk()
        self.desk.start()
        self.desk.round()
        self.desk.cut[rid] -= custody.ORPHAN_S + 1
        self.desk.round()
        self.assertEqual(self.k.auth["custody"]["rooms"], [])
        self.assertIn(unit_of(rid), self.bus.stopped)
        self.assertEqual(self.k.said("room_close")[0]["why"], "orphan")

    def test_la_unidad_que_acaba_sola(self):
        rid, _r, _b = self.opened()
        del self.bus.units[unit_of(rid)]
        self.desk.round()
        self.assertEqual(self.book.open, {})

    def test_retirar_cierra_las_salas(self):
        rid, _r, _b = self.opened()
        with mock.patch.object(custody._Link, "say", return_value=False):
            rem = self.ok(self.remove())["id"]
            self.ok(self.sign("sara", rem))
            self.ok(self.sign("cus", rem))
        self.assertIn(unit_of(rid), self.bus.stopped)
        self.assertFalse(self.desk.active())

    def test_presupuesto(self):
        lim, spent = {"hour": 1 << 20, "day": 4 << 20}, {}
        got = warned = 0
        while (r := custody.lease(spent, lim, 100.0, custody.LEASE))["lease"]:
            got += r["lease"]
            warned = warned or (r.get("warn") and got)
        self.assertEqual(got, 1 << 20)
        self.assertEqual(warned, 13 * custody.LEASE)                     # 80 % of 1 MiB, rounded up to a part
        self.assertAlmostEqual(r["resume_in"], 3500, delta=1)
        custody.give_back(spent, 100.0, 5000)
        self.assertEqual(custody.lease(spent, lim, 101.0, custody.LEASE)["lease"], 5000)
        for h in range(1, 4):
            while custody.lease(spent, lim, 100.0 + 3600 * h, custody.LEASE)["lease"]:
                pass
        self.assertEqual(custody.lease(spent, lim, 100.0 + 3600 * 4, custody.LEASE)["lease"], 0)      # the day
        self.assertEqual(custody.lease(spent, lim, 86400.0, custody.LEASE)["lease"], custody.LEASE)

    @mock.patch.object(custody, "KEEP_S", 0)
    def test_dos_salas_un_presupuesto(self):
        a, _r, _b = self.opened()
        b, _r2, _b2 = self.opened()
        for _ in range(10):
            for x in (a, b):
                self.desk._room_said(self.desk.links[x], {"lease": custody.LEASE})
        rooms = self.desk.answer("custody_list", {}, 1)["rooms"]
        self.assertEqual(sum(x["seen"] for x in rooms), custody.MIB)
        self.assertEqual({e["full"] for e in self.k.said("seen")}, {True, False})


class Sacar(Salas):
    def release(self, who="opi", path=None, reason="para el informe de enero"):
        path = path or self.path + "/a.c"
        return self.ask(who, "custody_ask", "window", custody.action("release", path, reason), path=path, reason=reason)

    def said(self, rid, what, unit, d):
        self.bus.units[unit]["pid"] = 910
        r, b = self.join(rid, what, 910)
        self.ok(r)
        self.assertEqual(list(self.book.readers.values()), [{1}])      # it reads while it lasts
        link = self.desk.links[rid]
        self.desk._job_said(link, d)
        self.assertEqual(self.book.readers, {})
        self.desk._gone(link)
        return r, b

    def hashed(self):
        rid = self.ok(self.release())["id"]
        self.no(self.sign("ana", rid), "state")                         # nothing to sign until the content is known
        self.said(rid, "hash", unit_of(rid, "hash"), {"sha256": SHA, "size": 10})
        return rid

    def test_the_job_is_told_the_disk_number_of_now(self):
        root = self.k.auth["custody"]["roots"][0]
        for now, told in ((root["dev"] + 2, root["dev"] + 2), (None, root["dev"])):
            with self.subTest(now=now):
                self.book.dev = {root["id"]: now}
                rid = self.ok(self.release())["id"]
                self.bus.units.setdefault(unit_of(rid, "hash"), {})["pid"] = 901
                r, _b = self.join(rid, "hash", 901)
                self.assertEqual(self.ok(r)["dev"], told)

    def test_what_is_denied_while_it_is_read_stays_denied(self):
        rid = self.ok(self.release())["id"]
        unit = unit_of(rid, "hash")
        self.bus.units[unit]["pid"] = 910
        self.ok(self.join(rid, "hash", 910)[0])
        link = self.desk.links[rid]
        for d in ({"sha256": SHA, "size": 10}, {"sha256": "x"}):
            self.desk._req(rid)["state"] = "denied"
            self.desk._job_said(link, d)
            self.assertEqual(self.desk._req(rid)["state"], "denied")

    def test_de_punta_a_punta(self):
        rid = self.hashed()
        e = self.k.said("request")[0]
        self.assertEqual((e["account"], e["sha256"], e["size"], e["reason"]), ("opi", SHA, 10, "para el informe de enero"))
        self.ok(self.sign("ana", rid))
        self.assertEqual(self.ok(self.sign("luis", rid))["state"], "copying")
        r, b = self.said(rid, "copy", unit_of(rid, "copy"), {"out": "/run/x/a.c"})
        self.assertEqual((r["sha256"], r["size"], r["uid"], r["path"]), (SHA, 10, 1001, self.path + "/a.c"))
        self.assertIn(b'"keep": 900', b.recv(4096))
        v = self.desk.answer("custody_req", {"id": rid}, 1)["req"]
        self.assertEqual((v["state"], v["out"], v["signs"]), ("done", "/run/x/a.c", ["ana", "luis"]))
        self.assertEqual(self.k.said("released")[0]["signers"], ["ana", "luis"])

    def test_lo_que_no_sale(self):
        self.no(self.release("ana"), "not_yours")
        self.no(self.release(path=self.path), "not_file")
        self.no(self.release(path=self.dir + "/x"), "not_in")
        self.no(self.release(path=self.path + "/no"), "path")
        self.no(self.release(reason="corto"), "reason")
        os.symlink("a.c", self.path + "/l")
        self.no(self.release(path=self.path + "/l"), "link")
        with mock.patch.object(custody, "COPY_MAX", 3):
            self.no(self.release(), "size")

    def test_si_el_fichero_cambia_no_sale(self):
        rid = self.hashed()
        self.ok(self.sign("ana", rid))
        self.ok(self.sign("luis", rid))
        self.said(rid, "copy", unit_of(rid, "copy"), {"error": "changed"})
        self.assertEqual(self.desk._req(rid)["state"], "failed")
        self.assertEqual(self.k.said("released"), [])

    def test_un_trabajo_que_no_llega(self):
        rid = self.ok(self.release())["id"]
        self.desk.round()
        self.assertEqual(self.desk._req(rid)["state"], "hashing")       # it has its minute
        self.k.clock += custody.OPENING_S + 1
        self.desk.round()
        self.assertEqual(self.desk._req(rid)["state"], "failed")
        rid = self.hashed()
        self.ok(self.sign("ana", rid))
        self.ok(self.sign("luis", rid))
        for _ in range(custody.TRIES + 1):                              # the copy is asked for again, a few times
            self.k.clock += custody.OPENING_S + 1
            self.desk.round()
        self.assertEqual(self.desk._req(rid)["state"], "failed")

    def test_una_cuenta_retirada(self):
        rid = self.hashed()
        self.k.accts["accounts"]["opi"]["status"] = "contained"
        self.no(self.sign("ana", rid), "state")


class Avisos(Base):
    def test_todo_lo_que_se_dice(self):
        from arx import kinds
        self.ok(self.add())
        base = {"at": time.time(), "account": "opi", "path": self.path, "id": "abc123", "kind": "release", "size": 3,
                "sha256": SHA, "reason": "x", "signers": ["ana", "luis"], "signer": "ana", "n": 1, "unit": "a.service",
                "hour": 1 << 20, "day": 4 << 20, "seen": 10, "programs": ["/bin/ls"], "files": ["/x"], "n_programs": 1,
                "n_files": 1, "why": "closed", "change": ["role"], "uid": 0, "comm": "cat", "op": "read", "full": True}
        for what in ("add", "remove", "request", "sign", "deny", "expired", "failed", "done", "released", "reader", "unread",
                     "reader_changed", "budget", "signer", "seen", "room_open", "room_close", "room_failed", "refused",
                     "unarmed", "absent", "noted", "back"):
            with self.subTest(what):
                got = custody.event_findings({**base, "action": "custody_" + what})
                self.assertTrue(got)
                for f in got:
                    self.assertIn(f["kind"], kinds.CATALOG if hasattr(kinds, "CATALOG") else kinds._PLANS)
                    self.assertTrue(f["detail"] and f["fp_key"] and f["sev"])
                    self.assertNotRegex(f["detail"], r"\{[a-z]")

    def test_las_negaciones_y_las_del_propio_guardian(self):
        self.ok(self.add())
        self.book.polled = [{"root": 1, "uid": 0, "comm": "cp", "op": "read", "n": 3, "at": 1, "pid": 5},
                            {"root": 1, "uid": 0, "comm": "arx", "op": "read", "n": 2, "at": 1, "pid": 77}]
        self.desk.tick()
        self.assertEqual([(e["comm"], e["n"]) for e in self.k.said("refused")], [("cp", 3)])
        self.assertEqual(self.desk.answer("custody_list", {}, 1)["own"], 2)

    def test_what_the_kernel_refused_says_who_and_what_to_do(self):
        got = custody.event_findings({"action": "custody_refused", "op": "read", "uid": 33, "comm": "tar", "n": 4,
                                      "path": "/srv/nominas/mayo.csv"})
        self.assertEqual([f["kind"] for f in got], ["custody_denied"])
        self.assertIn("/srv/nominas/mayo.csv", got[0]["detail"])
        self.assertIn("arx custody reader add", got[0]["detail"])
        self.assertEqual(custody.event_findings({"action": "custody_refused", "op": "lost", "n": 4}), [])

    def test_covers_pregunta_una_vez(self):
        self.ok(self.add())
        n = []

        def gate(req, **_k):
            n.append(req["op"])
            return self.desk.answer("custody_list", {}, 1)
        self.assertTrue(custody.covers(self.path + "/a.c"))             # in the gate, its own record
        custody._known["own"] = None                                    # in any other process of Arx
        with mock.patch.object(selfprotect, "ask_gate", gate):
            self.assertTrue(custody.covers(self.path + "/a.c"))
            self.assertTrue(custody.covers(self.path))
            self.assertFalse(custody.covers(self.path + "2"))
        self.assertEqual(n, ["custody_list"])


class Hilo(Base):
    """The thread of the desk, for real: it hears a room that closes and one that is cut."""

    def test_la_sala_que_se_cierra(self):
        mock.patch.stopall()
        for p in (mock.patch.dict(custody._known, own=None),            # the first to start is the last to stop
                  mock.patch.object(selfprotect, "SOCK", os.path.join(self.run_dir, "gate.sock")),
                  mock.patch.object(selfprotect, "_session_of", lambda pid, *_a: self.ident.get(pid)),
                  mock.patch.object(selfprotect, "_stat", lambda pid: (1, 7000 + pid)),
                  mock.patch.object(custody, "_refused", lambda _p: None)):
            p.start()
            self.addCleanup(p.stop)
        self.ok(self.add())
        self.addCleanup(self.desk.stop)
        s = Salas("test_quien_entra")
        s.__dict__.update({k: v for k, v in self.__dict__.items() if k in ("k", "desk", "bus", "path", "book", "ident")})
        self.addCleanup(s.doCleanups)
        for end in (b'{"done": 1, "unused": 0}\n', None):
            rid = self.ok(s.open())["id"]
            self.bus.units[unit_of(rid)]["pid"] = 900
            r, b = s.join(rid)
            self.ok(r)
            b.sendall(b'{"ready": 1}\n')
            b.settimeout(10)
            self.assertIn(b'"open": true', b.recv(4096))
            if end:
                b.sendall(end)
            else:
                b.close()
            until = time.monotonic() + 10
            while self.desk._room(rid) and time.monotonic() < until:
                time.sleep(0.02)
            self.assertIsNone(self.desk._room(rid))
        self.assertEqual([e["why"] for e in self.k.said("room_close")], ["closed", "ended"])
        self.desk.stop()
        self.assertFalse(self.desk._thread.is_alive())


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        unittest.main()
