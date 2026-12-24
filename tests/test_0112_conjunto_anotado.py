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

from arx.modules import bpflsm, selfprotect  # noqa: E402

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
        if s is None:
            raise OSError(2, "ENOENT")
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

    def anchor_put(self, *a, **kw):
        return True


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
                k.auth["set"].get("name") == (k.auth.get("set_intent") or {}).get("name"):
            raise Killed()
        if not world.persist_ok:
            return False
        for key in ("set", "set_intent", "set_prev"):
            if isinstance(k.auth.get(key), dict):
                world.disk[key] = copy.deepcopy(k.auth[key])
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
              mock.patch.object(bpflsm, "discard_set", lambda p: None)]
        for p in ps:
            p.start()
            self.addCleanup(p.stop)

    def gate_a_makes_its_set(self, kill_at=None):
        """El gate A (el de antes de protect on) crea su conjunto; muere en `kill_at`, si se dice."""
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
        a = self.gate_a_makes_its_set("before_files")
        (left,) = list(self.w.sets)
        self.assertEqual(self.w.disk["set"]["name"], os.path.basename(left))
        b = self.gate_b_starts()
        self.assertEqual(b.sec_state, "waiting", "lo espera: el guardián se lo pasa")
        self.assertIsNone(b.sec)
        self.assertEqual(b.events, [])
        _ = a

    def test_killed_once_it_guarded_the_secrets(self):
        """Lo del lab: con `gone` en lo anotado y sin poder abrirlo el que arranca, antes se daba por ajeno."""
        self.gate_a_makes_its_set(None)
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
        own = b.sec.path
        self.assertTrue(b._may_take(old))
        b._drop_own_for(old)
        self.assertIsNone(b.sec)
        self.assertNotIn(own, self.w.sets, "el suyo, quitado")
        self.assertEqual(b.auth["set"]["name"], os.path.basename(old), "y el que toma, como anotado del de antes")
        self.assertEqual(b.events[-1]["action"], "self_set_retaken")
        self.assertEqual(selfprotect.findings([dict(b.events[-1], at=1.0)])[0]["sev"], "med")

    def test_only_that_one_and_only_while_it_cannot_read_the_codes(self):
        b, old = self.stuck()
        self.assertFalse(b._may_take(ROOT + "/arx-sec-3"), "uno que no está anotado")
        b.totp_wait = False
        self.assertFalse(b._may_take(old), "leyendo los códigos, el suyo se queda")
        b.totp_wait, b.totp_wait_why = True, "sealed"
        self.assertFalse(b._may_take(old), "lo que falta es el TPM, no el conjunto")
        b.totp_wait_why, b.auth_seal = "kernel", "forged"
        self.assertFalse(b._may_take(old), "con un estado falseado no hay anotado que creer")

    def test_the_probe_of_the_previous_one_is_not_refused(self):
        b, old = self.stuck()
        with mock.patch.object(bpflsm, "pin_root", lambda: ROOT), \
                mock.patch.object(selfprotect, "set_not_arx", lambda p, registered=False: None):
            got = b._probe_set({"path": old, "contract": selfprotect.RELAY_CONTRACT})
            self.assertTrue(got["ok"], got)
            b.totp_wait = False
            got = b._probe_set({"path": old, "contract": selfprotect.RELAY_CONTRACT})
            self.assertEqual(got["why"], "has a set", "leyendo los códigos, como siempre")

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
