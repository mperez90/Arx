"""0.1.2 · el conjunto de los secretos, anotado antes de usarlo y reconocido por el gate siguiente.

Lab de pinroot: `arx protect off` y en seguida `arx protect on`. El gate hacía un conjunto nuevo y protect on lo
reiniciaba segundos después; el gate siguiente lo daba por ajeno («not the recorded set»: comparaba también el id de
`gone`, que quien no está registrado no puede abrir), hacía otro, el guardián no conseguía pasarle el anterior y
ninguna cuenta podía usar su código. Aquí: los ids se comparan en lo que ven los dos; el conjunto se crea en tres pasos
(su nombre anotado, el conjunto, anotado del todo) y no guarda nada antes del último; un gate muerto en cualquiera de
esos puntos deja algo que el siguiente reconoce; y si aun así el gate se quedó con uno suyo sin poder leer los códigos,
toma el anotado del gate anterior cuando el guardián se lo pasa.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import copy  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import bpflsm, gatecalm, selfprotect  # noqa: E402

BOOT = "boot-1"
ROOT = "/sys/fs/bpf"
SECRETS = (5, 42, 7)          # el fichero de los secretos, como lo guarda el conjunto


class Killed(Exception):
    """El gate muere aquí (SIGKILL): lo que dejó en el núcleo y en el disco se queda como está."""


class World:
    """El núcleo y el disco de mentira: los conjuntos fijados (con sus ids, quién está registrado y qué ficheros
    guardan) y el estado sellado del gate (gate-auth.json)."""

    def __init__(self):
        self.sets: dict[str, dict] = {}
        self.disk: dict = {}
        self.next_id = 100
        self.caller = None            # el gate que pregunta ahora (set_ids)
        self.kill_at = None           # dónde muere el gate A
        self.persist_ok = True
        self.alive: set = set()       # los pids vivos (los demás, muertos)
        self.ids_fail: set = set()    # set_ids no se puede leer ahora en estos (EMFILE)
        self.open_fail: set = set()   # ni sus mapas se pueden abrir ahora (EMFILE)
        self.fds: dict = {}

    def obj_get(self, path, flags=0):
        d, name = os.path.dirname(path), os.path.basename(path)
        if d not in self.sets:
            raise OSError(2, "ENOENT")
        if d in self.open_fail:
            raise OSError(24, "EMFILE")
        fd = 50000 + len(self.fds)
        self.fds[fd] = (d, name)
        return fd

    def map_items(self, fd, ks, vs, limit=0, **kw):
        d, name = self.fds[fd]
        s = self.sets.get(d) or {}
        if name == "files":
            return {bytes(16) + bytes([i]): b"\1\0\0\0" for i, _f in enumerate(s.get("files") or ())}
        if name == "who":
            return {bpflsm.who_key(p, bpflsm.ROLE_GATE, 1000 + p): b"\1\0\0\0" for p in s.get("who") or ()}
        return {}

    def stat(self, pid):
        return (int(pid), 1000 + int(pid)) if int(pid) in self.alive else None

    def create(self, me, pin=True, name=None):
        if self.kill_at == "before_create":
            raise Killed()
        path = os.path.join(ROOT, name or bpflsm.new_set_name()) if pin else None
        ids = {}
        for n in ("who", "files", "pins", "ids", "occupied", "tries", "lead", "gone"):
            self.next_id += 1
            ids[n] = self.next_id
        sec = FakeSet(self, path, ids, me)
        if path:
            self.sets[path] = {"ids": ids, "who": {me[0]}, "files": set(), "obj": sec}
        if self.kill_at == "after_create":
            raise Killed()
        return sec

    def set_ids(self, path):
        s = self.sets.get(path)
        if s is None or path in self.ids_fail:
            raise OSError(24 if path in self.ids_fail else 2, "EMFILE")
        # `gone` (IDS_ANY_FD): solo quien está registrado lo abre
        return {n: v for n, v in s["ids"].items() if n != "gone" or self.caller in s["who"]}

    def gate_record(self, key="set"):
        rec = self.disk.get(key)
        return rec if isinstance(rec, dict) and rec.get("boot") == BOOT else None

    def guarded_by(self):
        return [p for p, s in self.sets.items() if SECRETS in s["files"]]


class FakeSet:
    def __init__(self, world, path, ids, me):
        self.w, self.path, self.ids, self.me = world, path, ids, me
        self.pinned = bool(path)
        self.files: set = set()
        self.who = {(me[0], bpflsm.ROLE_GATE, me[1])}
        self.created = True

    def set_files(self, files, gen=None):
        if self.w.kill_at == "before_files":
            raise Killed()
        self.files = set(files)
        if self.path in self.w.sets:
            self.w.sets[self.path]["files"] = set(files)
        return True

    def generation(self):
        return 0

    def unpin(self):
        if self.path:
            self.w.sets.pop(self.path, None)
            self.path, self.pinned = None, False

    def close(self):
        pass

    def vacate(self, me):
        return False

    def anchor_put(self, kind, aux, aid, at, digest, only=False, new=False):
        self.anchors_now = getattr(self, "anchors_now", {})
        self.anchors_now[(kind, aux, aid)] = (at, digest)
        return True

    def anchors(self):
        return dict(getattr(self, "anchors_now", {}))

    def episodes(self):
        return {}

    def episode_put(self, *a):
        return True

    def carry_held(self, other):
        self.held_from = other

    def carry_trees(self, other):
        self.trees_from = other

    def guard_ids(self, ids):
        self.ids.update(ids)

    def set_who(self, entries):
        self.who = set(entries)

    def attempts(self):
        return []


def keeper(world, pid, disk_state=None):
    """Un gate que arranca: con lo que leyó de su estado sellado al arrancar."""
    k = selfprotect.Keeper.__new__(selfprotect.Keeper)
    k.lock, k.events, k.state_lock = threading.Lock(), [], threading.RLock()
    k._me = lambda: (pid, 1000 + pid)
    k.auth = copy.deepcopy(disk_state if disk_state is not None else world.disk)
    k.auth_seal, k._auth_recheck = "ok", None
    k.sec, k.sec_state, k._handover = None, "off", None
    k.totp_inode, k.totp_wait, k.totp_wait_why = (5, 42), False, None
    k.creating = lambda: contextlib.nullcontext()
    k._load_held = lambda: None
    k._totp_guard_key = lambda: SECRETS
    k._extra_guard = lambda: set()
    k._mark_made = lambda sec: None

    def persist(now=False):
        if world.kill_at == "before_record" and isinstance(k.auth.get("set"), dict) and \
                k.auth["set"].get("name") != (world.disk.get("set") or {}).get("name"):
            raise Killed()
        if not world.persist_ok:
            return False
        for key in ("set", "set_intent", "set_prev"):
            if isinstance(k.auth.get(key), dict):
                world.disk[key] = copy.deepcopy(k.auth[key])
            else:
                world.disk.pop(key, None)
        if world.kill_at == "after_intent" and "set" not in k.auth:
            raise Killed()
        return True
    k._persist_auth = persist
    return k


class _Patched(unittest.TestCase):
    def setUp(self):
        self.w = World()
        w = self.w
        ps = [mock.patch.object(bpflsm.SecretGuard, "create", w.create),
              mock.patch.object(bpflsm, "secret_sets", lambda root=None: list(w.sets)),
              mock.patch.object(bpflsm, "pin_root_ok", lambda root=None: True),
              mock.patch.object(selfprotect, "set_ids", w.set_ids),
              mock.patch.object(selfprotect, "gate_record", w.gate_record),
              mock.patch.object(selfprotect, "_boot_id", lambda: BOOT),
              mock.patch.object(selfprotect, "_set_occupied", lambda p: p in w.sets),
              mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"),     # el guardián lo sujeta
              mock.patch.object(selfprotect, "_set_orphan", lambda p: None),
              mock.patch.object(selfprotect, "_gate_in_who", lambda p, me: False),
              mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: None),
              mock.patch.object(selfprotect, "_drop_unlocked", lambda: None),
              mock.patch.object(bpflsm, "discard_set", lambda p: None),
              mock.patch.object(bpflsm, "obj_get", w.obj_get),
              mock.patch.object(bpflsm, "map_items", w.map_items),
              mock.patch.object(selfprotect, "_stat", w.stat),
              mock.patch.object(selfprotect, "_set_pinned", lambda rec: os.path.join(ROOT, (rec or {}).get("name") or
                                                                                    "?") in w.sets),
              mock.patch.object(selfprotect.os, "close", lambda fd, real=os.close: None if fd >= 50000 else real(fd))]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def gate_a_makes_its_set(self, kill_at=None, guard_alive=False):
        """El gate A (el de antes de protect on) crea su conjunto; muere en `kill_at`, si se dice. El guardián (99) queda
        registrado en él; vivo o no, según `guard_alive`."""
        if guard_alive:
            self.w.alive.add(99)
        self.w.kill_at, self.w.caller = kill_at, 10
        a = keeper(self.w, 10, disk_state={})
        try:
            a._establish_secrets()
        except Killed:
            pass
        self.w.kill_at = None
        for s in self.w.sets.values():
            s["who"].discard(10)          # muerto: ya no está vivo para nadie (el guardián sigue registrado)
            s["who"].add(99)
        return a

    def gate_b_starts(self):
        self.w.caller = 20
        b = keeper(self.w, 20)
        b._establish_secrets()
        return b


class TheSameSetSeenFromEitherSide(unittest.TestCase):
    def test_registered_or_not_and_maps_added_later(self):
        rec = {"who": 1, "files": 2, "gone": 9}
        self.assertTrue(selfprotect.same_set_ids({"who": 1, "files": 2}, rec), "sin registrar no se ve `gone`")
        self.assertTrue(selfprotect.same_set_ids({"who": 1, "files": 2, "gone": 9, "lead": 4}, rec),
                        "un mapa que se añadió después")
        self.assertFalse(selfprotect.same_set_ids({"who": 5, "files": 2}, rec), "otro «who»: otro conjunto")
        self.assertFalse(selfprotect.same_set_ids({"who": 1, "files": 3}, rec))
        self.assertFalse(selfprotect.same_set_ids({"files": 2}, {"files": 2}), "sin «who» no hay con qué")
        self.assertFalse(selfprotect.same_set_ids({"who": 1}, None))
        self.assertFalse(selfprotect.same_set_ids({"who": 1}, rec), "falta `files`, que todos abren: otro conjunto")
        self.assertFalse(selfprotect.same_set_ids({"who": 1, "files": 2, "pins": 3}, rec),
                         "uno que no estaba anotado y no es de los añadidos después")
        self.assertTrue(selfprotect.same_set_ids({"who": 1, "files": 2, "pins": 3}, dict(rec, pins=3)))

    def test_what_happened_after_protect_on(self):
        """El conjunto anotado por el gate de antes (registrado: con `gone`) visto por el que arranca (sin él)."""
        path = ROOT + "/arx-sec-1133406311701"
        rec = {"name": "arx-sec-1133406311701", "boot": BOOT, "ids": {"who": 1, "files": 2, "gone": 9}}
        with mock.patch.object(selfprotect, "set_ids", lambda p: {"who": 1, "files": 2}):
            self.assertIsNone(selfprotect.recorded_set_ok(path, rec))
        with mock.patch.object(selfprotect, "set_ids", lambda p: {"who": 7, "files": 2}):
            self.assertEqual(selfprotect.recorded_set_ok(path, rec), "not the recorded set")


class TheGateDiesAtEachStep(_Patched):
    """protect off → protect on: el gate A muere en cada punto de la creación de su conjunto, y el gate B que arranca
    después nunca se queda sin poder leer los códigos: o espera el de A (anotado, se lo pasa el guardián) o no hay nada
    de A que guarde los secretos y hace el suyo."""

    def test_killed_after_its_name_was_recorded(self):
        self.gate_a_makes_its_set("before_create")
        self.assertEqual(self.w.sets, {})
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "kernel")
        self.assertEqual(self.w.guarded_by(), [b.sec.path])

    def test_killed_with_the_set_made_and_not_recorded(self):
        self.gate_a_makes_its_set("after_create")
        (left,) = list(self.w.sets)
        self.assertEqual(self.w.sets[left]["files"], set(), "no guarda nada: se usa solo anotado")
        self.assertEqual(self.w.disk["set_intent"]["name"], os.path.basename(left))
        self.assertNotIn("set", self.w.disk)
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "kernel", "no lo espera")
        self.assertNotEqual(b.sec.path, left)
        self.assertEqual(self.w.guarded_by(), [b.sec.path], "y lee los códigos: nadie más los guarda")
        self.assertEqual([e["action"] for e in b.events], ["self_set_unconfirmed"], "ni crítico ni ajeno")
        got = selfprotect.findings([dict(b.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "info")

    def test_killed_before_the_record_of_the_set_reached_the_disk(self):
        self.gate_a_makes_its_set("before_record")
        (left,) = list(self.w.sets)
        self.assertEqual(self.w.sets[left]["files"], set())
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "kernel")
        self.assertEqual(self.w.guarded_by(), [b.sec.path])

    def test_killed_recorded_but_before_it_guarded_anything(self):
        self.gate_a_makes_its_set("before_files")
        (left,) = list(self.w.sets)
        self.assertEqual(self.w.disk["set"]["name"], os.path.basename(left))
        self.assertNotIn("set_intent", self.w.disk, "anotado del todo: la intención se fue en la misma escritura")
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "kernel", "vacío y sin nadie vivo: no guarda nada, no se espera")
        self.assertEqual([e["action"] for e in b.events], ["self_set_unconfirmed"], "y sin el crítico de «unlisted»")

    def test_the_same_with_the_guardian_alive_it_is_waited_for(self):
        self.gate_a_makes_its_set("before_files", guard_alive=True)
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "waiting", "lo espera: el guardián se lo pasa")
        self.assertEqual(b.events, [])

    def test_one_that_cannot_be_read_now_is_waited_for(self):
        """Un EMFILE de un momento al leer sus ids no es «no es»: el conjunto bueno del gate anterior se espera."""
        self.gate_a_makes_its_set(None, guard_alive=True)
        (left,) = list(self.w.sets)
        self.w.ids_fail.add(left)
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "waiting")
        self.assertIsNone(b.sec)
        self.assertEqual(b.events, [], "ni sin confirmar ni ajeno")

    def test_a_set_with_its_name_that_is_not_arxs_is_said(self):
        self.gate_a_makes_its_set("after_create")
        with mock.patch.object(selfprotect, "set_foreign_why", lambda p, registered=False: "foreign l_open"):
            b = self.gate_b_starts()
        self.assertIn("self_set_not_arx", [e["action"] for e in b.events], "su nombre no basta")
        self.assertNotIn("self_set_unconfirmed", [e["action"] for e in b.events])

    def test_one_in_doubt_for_too_long_is_said_and_not_waited_for(self):
        self.gate_a_makes_its_set(None, guard_alive=True)
        (left,) = list(self.w.sets)
        self.w.ids_fail.add(left)
        b = keeper(self.w, 20)
        self.w.caller = 20
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            b._establish_secrets()
            self.assertEqual(b.sec_state, "waiting")
            clock[0] += selfprotect.UNSURE_WAIT_MAX_S + 1
            b._establish_secrets()
        self.assertEqual(b.sec_state, "kernel", "deja de esperarse")
        self.assertIn("self_set_not_arx", [e["action"] for e in b.events], "y se dice")

    def test_the_same_when_its_maps_cannot_be_opened(self):
        """El anotado vacío, sin poder abrir «files» ni «who» (_unconfirmed en duda): el tope también se dice."""
        self.gate_a_makes_its_set("before_files")
        (left,) = list(self.w.sets)
        self.w.open_fail.add(left)
        b = keeper(self.w, 20)
        self.w.caller = 20
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            b._establish_secrets()
            self.assertEqual((b.sec_state, b.events), ("waiting", []))
            clock[0] += selfprotect.UNSURE_WAIT_MAX_S + 1
            b._establish_secrets()
        self.assertEqual(b.sec_state, "kernel")
        said = [e for e in b.events if e["action"] == "self_set_not_arx"]
        self.assertEqual(len(said), 1, "no en silencio")
        self.assertIn("files or who 24", said[0]["why"])

    def test_one_not_recorded_that_cannot_be_looked_at_has_the_same_cap(self):
        other = self.w.create((70, 1070), name="arx-sec-other")
        self.w.sets[other.path]["who"] = {70}
        b = keeper(self.w, 20, disk_state={})
        self.w.caller = 20
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect, "set_foreign_why",
                                  lambda p, registered=False: f"{selfprotect.UNSURE}: shape 24"):
            b._establish_secrets()
            self.assertEqual((b.sec_state, b.events), ("waiting", []))
            clock[0] += selfprotect.UNSURE_WAIT_MAX_S + 1
            b._establish_secrets()
        self.assertEqual(b.sec_state, "kernel")
        said = [e for e in b.events if e["action"] == "self_set_not_arx"]
        self.assertEqual(len(said), 1)
        self.assertIn("shape 24", said[0]["why"])

    def test_a_doubt_that_went_away_starts_again_from_zero(self):
        self.gate_a_makes_its_set(None, guard_alive=True)
        (left,) = list(self.w.sets)
        b = keeper(self.w, 20)
        self.w.caller = 20
        clock = [1000.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]):
            self.w.ids_fail.add(left)
            b._establish_secrets()                      # t=0: duda
            self.w.ids_fail.discard(left)
            for dt in (5, 100, 200):                    # se pudo mirar: se espera como siempre
                clock[0] = 1000.0 + dt
                b._establish_secrets()
            self.w.ids_fail.add(left)
            clock[0] = 1000.0 + selfprotect.UNSURE_WAIT_MAX_S + 81    # una sola duda, después
            b._establish_secrets()
        self.assertEqual(b.sec_state, "waiting", "una duda nueva, no la de antes")
        self.assertEqual(b.events, [])

    def test_killed_once_it_guarded_the_secrets(self):
        """Lo del lab: con `gone` en lo anotado y sin poder abrirlo el que arranca, antes se daba por ajeno."""
        self.gate_a_makes_its_set(None, guard_alive=True)
        (left,) = list(self.w.sets)
        self.assertEqual(self.w.guarded_by(), [left])
        self.assertIn("gone", self.w.disk["set"]["ids"])
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "waiting")
        self.assertEqual(b.events, [], "sin el crítico «not the recorded set»")

    def test_without_writing_its_state_it_does_not_pin_one(self):
        self.w.persist_ok = False
        a = self.gate_a_makes_its_set(None)
        self.assertEqual(self.w.sets, {}, "sin anotarlo, no se fija")
        self.assertTrue(a.sec_state.startswith("unpinned ("), a.sec_state)
        self.assertIn("sealed state", a.sec_state)
        self.assertEqual(a.sec.files, {SECRETS}, "y guarda igual, mientras viva el gate")


class ItsMapsAreMadeAgain(_Patched):
    """Subir de esquema un conjunto heredado rehace alguno de sus mapas («keep», «coreok»), con otro id: lo anotado se
    pone al día, para que el gate siguiente del mismo arranque lo reconozca."""

    def adopted(self):
        self.gate_a_makes_its_set(None)
        (path,) = list(self.w.sets)
        self.w.sets[path]["ids"].update(keep=212)
        self.w.caller = 20
        b = keeper(self.w, 20)
        b.sec, b.sec_state = self.w.sets[path]["obj"], "kernel"
        b.sec.ids, b.sec.created = dict(self.w.sets[path]["ids"]), False
        self.w.sets[path]["who"].add(20)
        self.assertTrue(b._record_set())
        return b, path

    def again(self, b, path, pinned=503, mine=503):
        self.w.sets[path]["ids"]["keep"], b.sec.ids["keep"] = pinned, mine

    def test_the_next_gate_takes_it(self):
        b, path = self.adopted()
        self.assertFalse(b._record_behind(b.sec))
        self.again(b, path)
        self.assertEqual(selfprotect.recorded_set_ok(path, self.w.disk["set"]), "not the recorded set")
        self.assertTrue(b._record_behind(b.sec))
        self.assertTrue(gatecalm._to_record(b))
        self.assertTrue(b._record_set())
        self.assertEqual(self.w.disk["set"]["ids"]["keep"], 503)
        self.assertIsNone(selfprotect.recorded_set_ok(path, self.w.disk["set"]))
        self.assertFalse(b._record_behind(b.sec))
        self.assertFalse(gatecalm._to_record(b))

    def test_it_is_written_once(self):
        b, path = self.adopted()
        self.again(b, path)
        with mock.patch.object(b, "_persist_auth", side_effect=b._persist_auth) as written:
            for _ in range(3):
                self.assertTrue(b._record_set())
        self.assertEqual(written.call_count, 1)

    def test_what_did_not_reach_the_disk_is_tried_again(self):
        b, path = self.adopted()
        self.again(b, path)
        self.w.persist_ok = False
        self.assertFalse(b._record_set())
        self.assertTrue(b._record_behind(b.sec), "sigue pendiente")
        self.w.persist_ok = True
        self.assertTrue(b._record_set())
        self.assertEqual(self.w.disk["set"]["ids"]["keep"], 503)

    def test_only_the_maps_that_this_gate_has_open(self):
        b, path = self.adopted()
        self.again(b, path, pinned=999)
        self.assertFalse(b._record_set())
        self.assertEqual(self.w.disk["set"]["ids"]["keep"], 212)

    def test_the_other_ids_of_its_list_do_not_count(self):
        b, _path = self.adopted()
        b.sec.guard_ids({"kept-1": 7001})
        self.assertFalse(b._record_behind(b.sec))

    def test_the_upgrade_writes_it_before_it_loads_the_programs(self):
        b, path = self.adopted()
        seen = []

        def upgrade():
            self.again(b, path)
            b.sec.maps_made()
            seen.append(self.w.disk["set"]["ids"]["keep"])
            raise OSError(12, "ENOMEM")
        b.sec.upgrade_programs = upgrade
        b._mend_set({"file_open": "old"}, True)
        self.assertEqual(seen, [503])

    def test_the_set_says_it_when_its_maps_are_made(self):
        order = []
        sec = bpflsm.SecretGuard.__new__(bpflsm.SecretGuard)
        sec.path, sec.schema, sec.who, sec.fds = "/x", 1, set(), {"occupied": 9}
        sec.maps_made = lambda: order.append("made")
        with mock.patch.object(sec, "_new_maps", lambda: order.append("maps")), \
                mock.patch.object(sec, "_exit_guards", lambda *a, **k: order.append("guards")), \
                mock.patch.object(sec, "mend", lambda *a: order.append("mend")), \
                mock.patch.object(bpflsm, "map_update", lambda *a, **k: None):
            sec.upgrade_programs()
        self.assertEqual(order[:2], ["maps", "made"])
        self.assertIn("mend", order[2:])


class TheWayOutWhenItMadeItsOwn(_Patched):
    """Si el gate se quedó con uno suyo y otro conjunto guarda los códigos (totp_wait «kernel»), el guardián le pasa
    el anotado por el gate anterior y lo toma: ninguna cuenta se queda sin código y sin salida."""

    def stuck(self):
        self.gate_a_makes_its_set(None)
        (old,) = list(self.w.sets)
        self.w.caller = 20
        b = keeper(self.w, 20)
        b.sec = self.w.create((20, 1020), name="arx-sec-2")
        self.w.sets[b.sec.path]["who"] = {20}
        b.sec_state = "kernel"
        b._record_set()
        b.totp_wait, b.totp_wait_why = True, "kernel"
        return b, old

    def test_its_own_record_keeps_the_previous_one(self):
        b, old = self.stuck()
        self.assertEqual(self.w.disk["set"]["name"], "arx-sec-2")
        self.assertEqual(self.w.disk["set_prev"]["name"], os.path.basename(old))

    def test_it_takes_the_recorded_one_of_the_previous_gate(self):
        b, old = self.stuck()
        own_set = b.sec
        own = own_set.path
        own_set.anchor_put(14, 0, 1, 3.0, b"w" * 32)          # la ventana, en el suyo
        self.assertTrue(b._may_take(old))
        b._start_take(old)
        self.assertIsNone(b.sec)
        self.assertIn(own, self.w.sets, "el suyo sigue hasta tener el otro")
        self.assertEqual(self.w.disk["set"]["name"], os.path.basename(old), "y en el disco antes de nada")
        self.assertEqual(self.w.disk["set_prev"]["name"], os.path.basename(own))
        b.sec = self.w.sets[old]["obj"]                       # adoptado (_establish_secrets con el relevo)
        b._end_take(old)
        self.assertNotIn(own, self.w.sets, "el suyo, quitado después")
        self.assertEqual(b.sec.anchors().get((14, 0, 1)), (3.0, b"w" * 32), "con lo que llevaba dentro")
        self.assertIs(b.sec.held_from, own_set)
        self.assertIs(b.sec.trees_from, own_set, "y lo de los árboles")
        self.assertEqual(b.events[-1]["action"], "self_set_retaken")
        self.assertEqual(selfprotect.findings([dict(b.events[-1], at=1.0)])[0]["sev"], "med")

    def test_if_it_cannot_take_it_keeps_its_own(self):
        b, old = self.stuck()
        own_set = b.sec
        b._start_take(old)
        b._end_take(old)                                      # la adopción falló: b.sec sigue vacío
        self.assertIs(b.sec, own_set)
        self.assertIn(own_set.path, self.w.sets)
        self.assertEqual(b.auth["set"]["name"], "arx-sec-2", "anotado otra vez el suyo")

    def test_a_previous_one_that_is_still_there_is_not_replaced_by_one_that_is_not(self):
        """E2: N0 (con los secretos) como el de antes; si el suyo (N1) se fue, el siguiente gate sigue esperando N0."""
        b, old = self.stuck()                                 # set = N1 (arx-sec-2), set_prev = N0 (old)
        self.w.sets.pop(b.sec.path)                           # N1 ya no está
        c = keeper(self.w, 30)
        c.sec = self.w.create((30, 1030), name="arx-sec-3")
        c.sec_state = "kernel"
        c._record_set()
        self.assertEqual(self.w.disk["set_prev"]["name"], os.path.basename(old), "no se pisa con N1, que no está")

    def test_the_next_gate_waits_also_for_the_previous_one(self):
        b, old = self.stuck()
        self.w.sets.pop(b.sec.path)
        self.w.alive.add(99)
        c = keeper(self.w, 30)
        self.w.caller = 30
        c._establish_secrets()
        self.assertEqual(c.sec_state, "waiting", "N0, el anotado antes (set_prev), se espera")
        self.assertNotIn("self_set_not_arx", [e["action"] for e in c.events])

    def test_a_previous_one_that_cannot_be_read_now_is_waited_for(self):
        """El conjunto en set_prev, con un EMFILE al leer sus ids: duda (se espera), no «no es el anotado»."""
        b, old = self.stuck()
        self.w.sets.pop(b.sec.path)
        self.w.alive.add(99)
        self.w.ids_fail.add(old)
        c = keeper(self.w, 30)
        self.w.caller = 30
        c._establish_secrets()
        self.assertEqual(c.sec_state, "waiting")
        self.assertIsNone(c.sec, "y sin otro al lado")
        self.assertEqual(c.events, [])

    def test_the_same_once_it_was_handed_over(self):
        b, old = self.stuck()
        self.w.sets.pop(b.sec.path)
        self.w.ids_fail.add(old)
        c = keeper(self.w, 30)
        self.w.caller = 30
        c.sec, c.sec_state = self.w.sets[old]["obj"], "kernel"
        c._check_adopted()
        self.assertIs(c.sec, self.w.sets[old]["obj"], "no lo suelta")
        self.assertTrue(c._adopt_unverified, "lo vuelve a mirar en la vuelta siguiente")
        self.assertEqual(c.events, [])
        self.w.ids_fail.discard(old)
        c._check_adopted()
        self.assertFalse(c._adopt_unverified)
        self.assertEqual(c.auth["set"]["name"], os.path.basename(old), "el de antes pasa a ser el de ahora")
        self.assertEqual(c.events, [])

    def test_what_could_not_be_passed_is_said_and_the_denied_are_kept(self):
        b, old = self.stuck()
        own_set = b.sec
        own_set.anchor_put(14, 0, 1, 3.0, b"w" * 32)
        own_set.attempts = lambda: [("denied", 1)]
        own_set.who = {(20, bpflsm.ROLE_GATE, 1020), (99, bpflsm.ROLE_GUARD, 1099)}
        b._start_take(old)
        b.sec = adopted = self.w.sets[old]["obj"]

        def full(*a, **kw):
            raise OSError(7, "E2BIG")
        adopted.anchor_put = full
        swallowed = []
        with mock.patch.object(selfprotect.vitals, "swallowed", lambda where, err: swallowed.append(where)), \
                mock.patch.object(selfprotect, "_stat", lambda pid: (1, 1000 + pid)):
            b._end_take(old)
        self.assertNotIn(own_set.path or "-", self.w.sets)
        self.assertEqual(b._attempts_carry, [("denied", 1)], "lo negado aún sin leer, pasado igual")
        self.assertIn((99, bpflsm.ROLE_GUARD, 1099), adopted.who, "y lo que va después del paso que falló")
        self.assertEqual(swallowed, ["selfprotect.Keeper._carry_into"])
        ev = b.events[-1]
        self.assertEqual((ev["action"], ev.get("carried")), ("self_set_retaken", False))
        got = selfprotect.findings([dict(ev, at=1.0)])[0]
        self.assertEqual(got["sev"], "high")
        self.assertIn("no todo lo que guardaba", got["detail"])

    def test_an_anchor_that_does_not_fit_leaves_out_only_itself(self):
        b, old = self.stuck()
        own_set = b.sec
        own_set.anchor_put(15, 0, 9, 1.0, b"m" * 32)
        own_set.anchor_put(14, 0, 1, 3.0, b"w" * 32)          # la ventana
        b._start_take(old)
        b.sec = adopted = self.w.sets[old]["obj"]
        put = adopted.anchor_put

        def picky(kind, *a, **kw):
            if kind == 15:
                raise OSError(7, "E2BIG")
            return put(kind, *a, **kw)
        adopted.anchor_put = picky
        with mock.patch.object(selfprotect.vitals, "swallowed", lambda where, err: None):
            b._end_take(old)
        self.assertEqual(adopted.anchors().get((14, 0, 1)), (3.0, b"w" * 32), "la ventana pasa igual")
        self.assertFalse(b.events[-1].get("carried", True))

    def test_only_that_one_and_only_while_it_cannot_read_the_codes(self):
        b, old = self.stuck()
        self.assertFalse(b._may_take(ROOT + "/arx-sec-3"), "uno que no está anotado")
        b.totp_wait = False
        self.assertFalse(b._may_take(old), "leyendo los códigos, el suyo se queda")
        b.totp_wait, b.totp_wait_why = True, "sealed"
        self.assertFalse(b._may_take(old), "lo que falta es el TPM, no el conjunto")
        b.totp_wait_why, b.auth_seal = "kernel", "forged"
        self.assertFalse(b._may_take(old), "con un estado falseado no hay anotado que creer")

    def unchecked(self, seal):
        """Como stuck, con el estado sin comprobar: lo del disco se leyó al arrancar y el suyo no se pudo anotar."""
        b, old = self.stuck()
        rec = self.w.disk["set_prev"]
        b.auth.pop("set_prev")
        b.auth_seal, b._auth_recheck = "unavailable", {"set": rec, "tpm": seal}
        return b, old, rec

    def test_with_its_state_unchecked_it_takes_the_one_on_disk(self):
        """El conjunto anotado es el que cierra la llave con la que se comprueba el estado: se toma por lo del disco, y lo
        que vale en el estado del gate lo pone la comprobación."""
        b, old, rec = self.unchecked({"mac": "x"})
        own = b.sec.path
        self.assertTrue(b._may_take(old))
        self.assertFalse(b._may_take(ROOT + "/arx-sec-3"), "uno que no está anotado")
        b._start_take(old)
        self.assertIsNone(b.sec)
        self.assertNotIn("set", b.auth, "lo del disco no entra sin comprobarse")
        self.assertEqual(b.auth["set_prev"]["name"], os.path.basename(own))
        b.sec = self.w.sets[old]["obj"]
        b.auth_seal, b._auth_recheck, b.auth["set"] = "ok", None, rec      # comprobado al tomarlo (_recheck_auth)
        b._end_take(old)
        self.assertNotIn(own, self.w.sets)
        self.assertEqual(b.auth["set"], rec)

    def test_with_its_state_unchecked_and_no_way_to_take_it_it_keeps_its_own(self):
        b, old, _rec = self.unchecked({"mac": "x"})
        own_set, own_rec = b.sec, b.auth["set"]
        b._start_take(old)
        b._end_take(old)
        self.assertIs(b.sec, own_set)
        self.assertEqual(b.auth["set"], own_rec)

    def test_what_is_on_disk_without_a_seal_is_not_taken(self):
        for seal in ({}, None, {"kind": "tpm2"}):
            b, old, _rec = self.unchecked(seal)
            self.assertFalse(b._may_take(old), seal)
            self.w.sets.clear()

    def test_the_probe_of_the_previous_one_is_not_refused(self):
        b, old = self.stuck()
        with mock.patch.object(bpflsm, "pin_root", lambda: ROOT), \
                mock.patch.object(selfprotect, "set_not_arx", lambda p, registered=False: None):
            got = b._probe_set({"path": old, "contract": selfprotect.RELAY_CONTRACT})
            self.assertTrue(got["ok"], got)
            b.totp_wait = False
            got = b._probe_set({"path": old, "contract": selfprotect.RELAY_CONTRACT})
            self.assertEqual(got["why"], "has a set", "leyendo los códigos, como siempre")

    def relayed(self, b, path):
        with mock.patch.object(bpflsm, "pin_root", lambda: ROOT), \
                mock.patch.object(selfprotect, "set_not_arx", lambda p, registered=False: None):
            return b._probe_set({"path": path, "contract": selfprotect.RELAY_CONTRACT}, relay=True)

    def test_the_relay_probes_it_with_the_state_unchecked(self):
        """El relevo tiene el conjunto que cierra la llave con la que se comprueba el estado: se mira lo anotado en el
        disco, como con el guardián."""
        b, old, _rec = self.unchecked({"mac": "x"})
        got = self.relayed(b, old)
        self.assertTrue(got["ok"], got)
        self.assertEqual(b._relay_set_why(ROOT + "/arx-sec-3"), "not the recorded set")
        b.auth_seal = "forged"
        self.assertFalse(self.relayed(b, old)["ok"])
        self.assertEqual(b._relay_set_why(old), "no record of this boot")

    def test_the_relay_brings_nothing_from_a_disk_without_a_seal(self):
        for seal in ({}, None, {"kind": "tpm2"}):
            b, old, _rec = self.unchecked(seal)
            self.assertEqual(b._relay_set_why(old), "no record of this boot", seal)
            self.w.sets.clear()

    def test_the_relay_brings_the_previous_one_of_a_checked_state(self):
        b, old = self.stuck()
        self.assertIsNone(b._relay_set_why(old))
        self.assertIsNone(b._relay_set_why(b.sec.path), "y el suyo")
        b.auth["set_prev"] = dict(b.auth["set_prev"], boot="otro arranque")
        self.assertEqual(b._relay_set_why(old), "not the recorded set")

    def handover(self, b, old, checked):
        """La entrega del relevo por la orden: `checked` es lo que dice la comprobación con el conjunto ya tomado."""
        steps = []

        def establish(force=False):
            b.sec, b._adopt_unverified, b.totp_wait = self.w.sets[old]["obj"], True, False

        def check():
            steps.append("check")
            b._adopt_unverified = False
            if not checked:
                b.sec = None
        b._establish_secrets, b._check_adopted = establish, check
        b._merge_auth = lambda other: steps.append("merge")
        b._relay_gap = lambda gap: None
        b.accts = {"accounts": {}}
        with mock.patch.object(selfprotect, "is_service", lambda pid: False), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: True), \
                mock.patch.object(selfprotect.Keeper, "_handover_proof", lambda self, req: None):
            got = b._dispatch("secrets_handover", {"path": old, "auth": {}}, 9)
        return got, steps

    def test_what_the_relay_hands_is_checked_before_its_state_counts(self):
        b, old, _rec = self.unchecked({"mac": "x"})
        got, steps = self.handover(b, old, True)
        self.assertTrue(got["ok"], got)
        self.assertEqual(steps, ["check", "merge"])

    def test_one_that_does_not_match_the_checked_state_is_let_go(self):
        b, old, _rec = self.unchecked({"mac": "x"})
        got, steps = self.handover(b, old, False)
        self.assertFalse(got["ok"], got)
        self.assertEqual(steps, ["check"])

    def test_the_guardian_hands_the_previous_one_too(self):
        b, old = self.stuck()
        handed = []
        with mock.patch.object(selfprotect, "_main_pid", lambda unit, now=None: 77), \
                mock.patch.dict(selfprotect._ambiguous, {}, clear=True), \
                mock.patch.dict(selfprotect._forged, {}, clear=True), \
                mock.patch.object(selfprotect, "unit_foreign", lambda unit: ([], [])), \
                mock.patch.object(selfprotect, "_gate_tampered", lambda gate: None), \
                mock.patch.object(selfprotect, "_guard_registered", lambda p: True), \
                mock.patch.object(bpflsm, "obj_get", lambda p, f=0: 60), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None), \
                mock.patch.object(selfprotect, "probe_outsider", lambda p: None), \
                mock.patch.object(selfprotect, "_handover_origins", lambda: {}), \
                mock.patch.object(selfprotect, "_relay_holding", lambda: None), \
                mock.patch.object(selfprotect, "hand_set",
                                  lambda path, who, gate, extra=None: handed.append(path) or {"ok": True}):
            self.w.caller = 99
            selfprotect._try_handover_locked({"started": 1.0})
        self.assertIn(old, handed)


if __name__ == "__main__":
    unittest.main()
