"""0.1.2 · el estado del gate que falta, con TPM: con su llave sellada o con rastros suyos, «forged»; sin ellos pero con
el contador de Arx pasado de cero, «previous» (hubo antes una instalación de Arx: crítico, y del disco solo lo que no
afloja); nunca usado, una primera vez. Si el TPM no contesta, se vuelve a mirar el contador.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ctypes  # noqa: E402
import errno  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402

RC_RETRY = 0x922


class FakeTPM:
    """Lo justo de un TPM 2.0 para el contador de Arx: NV_ReadPublic, NV_DefineSpace, NV_Increment y NV_Read, sobre los
    bytes que manda NVCounter. Con `down`, no contesta (TPM_RC_RETRY). Como la especificación (y swtpm, medido): el
    primer incremento de un contador recién definido parte del mayor valor que tuvo cualquier contador de este TPM,
    también uno ya quitado (`highest`)."""

    def __init__(self):
        self.nv: dict[int, dict] = {}
        self.down = False
        self.highest = 0

    def xfer(self, cmd: bytes):
        _tag, size, cc = struct.unpack(">HII", cmd[:10])
        assert size == len(cmd)
        if self.down:
            return RC_RETRY, b""
        body = cmd[10:]
        if cc == tpmseal.CC_NV_READPUBLIC:
            idx = struct.unpack(">I", body[:4])[0]
            if idx not in self.nv:
                return 0x18B, b""
            return 0, b"\0" * 16
        if cc == tpmseal.CC_NV_DEFINE:
            assert struct.unpack(">I", body[:4])[0] == tpmseal.TPM_RH_OWNER
            p = 8 + struct.unpack(">I", body[4:8])[0]
            p += 2 + struct.unpack(">H", body[p:p + 2])[0]
            idx = struct.unpack(">I", body[p + 2:p + 6])[0]
            if idx in self.nv:
                return 0x14C, b""
            self.nv[idx] = {"value": None}
            return 0, b""
        idx = struct.unpack(">I", body[4:8])[0]
        if idx not in self.nv:
            return 0x18B, b""
        slot = self.nv[idx]
        if cc == tpmseal.CC_NV_INCREMENT:
            slot["value"] = (slot["value"] if slot["value"] is not None else self.highest) + 1
            self.highest = max(self.highest, slot["value"])
            return 0, b""
        if cc == tpmseal.CC_NV_READ:
            if slot["value"] is None:
                return tpmseal.RC_NV_UNINITIALIZED, b""
            return 0, struct.pack(">I", 10) + struct.pack(">H", 8) + struct.pack(">Q", slot["value"]) + b"\0" * 5
        return 0x143, b""


class _WithTPM(unittest.TestCase):
    """Un TPM falso para el contador; la llave del estado, en claro (sellarla con el TPM de verdad lo prueba el lab con
    swtpm)."""

    def setUp(self):
        super().setUp()
        self.tpm = tpm = FakeTPM()

        class Counter(tpmseal.NVCounter):
            def __init__(self, index=tpmseal.NV_INDEX, device=None):
                super().__init__(index, device or "/dev/fake-tpm")

            def _xfer(self, cmd):
                return tpm.xfer(cmd)
        self.counter = Counter(device="/dev/fake-tpm")
        self.key_kind = "plain"
        for p in (mock.patch.object(tpmseal, "available", lambda: True),
                  mock.patch.object(tpmseal, "NVCounter", Counter),
                  mock.patch.object(tpmseal, "_state_key",
                                    lambda name, create: (None, self.key_kind) if self.key_kind != "tpm2"
                                    else (b"k" * 32, "tpm2")),
                  mock.patch.dict(tpmseal._nv, {"counter": None, "why": None, "at": 0.0})):
            p.start()
            self.addCleanup(p.stop)

    def sealed(self, times=3):
        self.counter.ensure()
        for _ in range(times - 1):
            self.counter.increment()


class TheTPMSaysWhetherArxWasHereBefore(_WithTPM):
    def test_its_key_still_sealed_without_the_state_is_forged(self):
        self.sealed()
        for kind in ("tpm2", "lost"):
            with self.subTest(kind=kind):
                self.key_kind = kind
                self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "forged")

    def test_a_counter_past_zero_without_the_key_is_an_earlier_installation(self):
        self.sealed()
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "previous")

    def test_never_used_is_a_first_time(self):
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_a_counter_defined_but_never_raised_is_a_first_time(self):
        self.counter.define()
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_a_tpm_that_does_not_answer_now_is_not_a_first_time(self):
        self.sealed()
        self.tpm.down = True
        self.assertIsNone(tpmseal._nv_seen())
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "unavailable")
        with mock.patch.object(tpmseal.NVCounter, "_xfer", mock.Mock(side_effect=OSError("busy"))):
            self.assertIsNone(tpmseal._nv_seen())

    def test_judging_a_state_without_seal_does_not_create_the_counter(self):
        """H4: un estado de antes de sellar, en un TPM que Arx nunca usó: «unsealed», y el contador sigue sin crear."""
        self.assertEqual(tpmseal.state_open(selfprotect.GATE_SEAL, {"counters": {}})[0], "unsealed")
        self.assertEqual(self.tpm.nv, {})
        self.sealed()
        self.assertEqual(tpmseal.state_open(selfprotect.GATE_SEAL, {"counters": {}})[0], "forged")

    def test_without_a_device_there_is_no_counter_to_read(self):
        with mock.patch.object(tpmseal.NVCounter, "__init__", lambda c, index=0, device=None: (
                setattr(c, "index", tpmseal.NV_INDEX), setattr(c, "device", None), setattr(c, "_lock", None))[0]):
            self.assertEqual(tpmseal._nv_seen(), 0)

    def test_with_the_owner_password_set_nothing_is_defined_and_nothing_is_forged(self):
        real = self.tpm.xfer

        def owner_locked(cmd):
            if struct.unpack(">I", cmd[6:10])[0] == tpmseal.CC_NV_DEFINE:
                return 0x9A2, b""                                            # TPM_RC_BAD_AUTH
            return real(cmd)
        self.counter._xfer = owner_locked
        with self.assertRaises(tpmseal.TPMError):
            self.counter.ensure()
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")

    def test_without_a_tpm_it_is_for_the_disk_to_say(self):
        with mock.patch.object(tpmseal, "available", lambda: False):
            self.sealed()
            self.assertEqual(tpmseal.state_missing(selfprotect.GATE_SEAL), "empty")


class Bpffs:
    """Los conjuntos fijados sin el núcleo: cada conjunto, sus mapas (anchors, who, files, occupied) en diccionarios;
    obj_get, map_items, map_update, map_delete, secret_sets y discard_set sobre ellos (descriptores de /dev/null)."""

    MAPS = ("anchors", "who", "files", "occupied")

    def __init__(self, test):
        self.sets: dict[str, dict] = {}
        self.fd_map: dict[int, tuple] = {}
        self.fds: list = []
        for name in ("obj_get", "map_items", "map_update", "map_delete"):
            p = mock.patch.object(bpflsm, name, getattr(self, name))
            p.start()
            test.addCleanup(p.stop)
        for p in (mock.patch.object(bpflsm, "secret_sets", lambda root=None: sorted(self.sets)),
                  mock.patch.object(bpflsm, "discard_set", lambda path: self.sets.pop(path, None))):
            p.start()
            test.addCleanup(p.stop)
        test.addCleanup(self._close)

    def _close(self):
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass                     # ya lo cerró quien lo tenía (SecretGuard.close)

    def _fd(self, path, name):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.fds.append(fd)
        self.fd_map[fd] = (path, name)
        return fd

    def make(self, path, gate=(4242, 7)):
        """Un conjunto con este gate registrado y ocupado, y su SecretGuard."""
        self.sets[path] = {n: {} for n in self.MAPS}
        self.sets[path]["who"][bpflsm.who_key(gate[0], bpflsm.ROLE_GATE, gate[1])] = struct.pack("<I", 1)
        self.sets[path]["occupied"][struct.pack("<I", 0)] = struct.pack("<I", bpflsm.SET_SCHEMA)
        g = bpflsm.SecretGuard(path, {n: self._fd(path, n) for n in self.MAPS}, {}, True)
        g.who = {(gate[0], bpflsm.ROLE_GATE, gate[1])}
        return g

    def obj_get(self, path, flags=0):
        d, name = os.path.split(path)
        if d not in self.sets or name not in self.sets[d]:
            raise bpflsm.BpfError(errno.ENOENT, "no such pin")
        return self._fd(d, name)

    def _box(self, fd):
        path, name = self.fd_map[fd]
        return self.sets.get(path, {}).setdefault(name, {})

    def map_items(self, fd, ks, vs, limit=0, whole=False):
        return dict(self._box(fd))

    def map_update(self, fd, k, v, flags=0):
        if flags == bpflsm.BPF_NOEXIST and k in self._box(fd):
            raise bpflsm.BpfError(errno.EEXIST, "File exists")
        self._box(fd)[k] = v

    def map_delete(self, fd, k):
        return self._box(fd).pop(k, None) is not None

    def anchors(self, path, kind):
        return [struct.unpack("<IIQ", k) for k in self.sets[path]["anchors"] if struct.unpack("<IIQ", k)[0] == kind]


def _permit(what="remove", used=True, live=True):
    return {"what": what, "to": "0.1.1.1" if what == "downgrade" else None, "by": "mperez",
            "until": time.time() + (600 if live else -1), "used_at": time.time() if used else None, "gate": True}


class TheGateLeavesAHandoffWhenRemovedWithAPermit(_Gate):
    """Al quitarse Arx con el permiso ya usado y su paquete en marcha, el gate deja en su conjunto el traspaso para el
    gate siguiente de este arranque; el conjunto no guarda ya nada y queda vacante. Cualquier otra salida, como antes."""

    SET = "/sys/fs/bpf/arx-sec-1"

    def setUp(self):
        super().setUp()
        self.fs = Bpffs(self)
        for p in (mock.patch.object(selfprotect, "_soft_count", lambda: 0),
                  mock.patch.object(selfprotect, "_boot_id", lambda: "boot-a")):
            p.start()
            self.addCleanup(p.stop)

    def _leave(self, permit=None, what="remove", transaction=True):
        self.start()
        self.k.sec = self.fs.make(self.SET, gate=self.k._me())
        self.k.sec.files = {(1, 2, 0)}
        self.fs.sets[self.SET]["files"][bpflsm.file_key(1, 2)] = struct.pack("<I", 1)
        if permit is not None:
            self.k.permits[what] = permit
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": transaction), \
                mock.patch.object(tpmseal, "available", lambda: False):
            self.k.leave_secrets()
        return self.fs.sets.get(self.SET)

    def test_with_the_permit_used_it_leaves_the_handoff_in_a_vacant_set_that_guards_nothing(self):
        got = self._leave(_permit())
        self.assertIsNotNone(got)
        self.assertEqual(self.fs.anchors(self.SET, bpflsm.ANCHOR_PURGE_HANDOFF), [(bpflsm.ANCHOR_PURGE_HANDOFF, 0, 0)])
        self.assertEqual(got["files"], {})
        self.assertEqual(got["occupied"], {})
        self.assertTrue(selfprotect._holds_handoff(self.SET))

    def test_the_package_removal_keeps_a_set_with_a_handoff_and_drops_the_others(self):
        self._leave(_permit())
        other = self.fs.make("/sys/fs/bpf/arx-sec-2")
        other.vacate(next(iter(other.who)))
        with mock.patch.object(selfprotect, "_relay_holding", lambda: None):
            selfprotect.release_relay(wait=0)
        self.assertEqual(sorted(self.fs.sets), [self.SET])

    def test_without_the_permit_used_or_the_package_running_there_is_no_handoff(self):
        for permit, transaction, left in ((_permit(used=False), True, False), (_permit(), False, False),
                                          (_permit(live=False), True, True)):
            with self.subTest(permit=permit, transaction=transaction):
                self.fs.sets.clear()
                got = self._leave(permit, transaction=transaction)
                self.assertEqual(got is not None, left)                  # quitado, o vacante como en una actualización
                self.assertFalse(got and self.fs.anchors(self.SET, bpflsm.ANCHOR_PURGE_HANDOFF))

    def test_a_downgrade_takes_the_set_away_as_before(self):
        self.assertIsNone(self._leave(_permit("downgrade"), what="downgrade"))

    def test_the_permit_check_of_the_package_is_what_uses_it(self):
        self.start()
        self.k.permits["remove"] = _permit(used=False)
        with self.from_package():
            self.assertTrue(self.ask({"op": "permit_check", "what": "remove"})["permit"])
        self.assertFalse(self.k._removed_with_permit())                           # sin el paquete en marcha, no
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.assertTrue(self.k._removed_with_permit())


REAL_MAP_ITEMS = bpflsm.map_items


class KernelMap:
    """Un mapa visto por bpf(2): la clave siguiente y el valor de una, con los errores que se le pidan."""

    def __init__(self, box):
        self.box, self.next_error, self.look_error, self.again = box, {}, {}, False

    def __enter__(self):
        self.patches = [mock.patch.object(bpflsm, "_sys", self.next_key), mock.patch.object(bpflsm, "_elem", self.look)]
        for p in self.patches:
            p.start()
        return self

    def __exit__(self, *exc):
        for p in self.patches:
            p.stop()

    def next_key(self, cmd, attr):
        cur, nxt = struct.unpack_from("<QQ", attr, 8)
        keys = list(self.box)
        i = keys.index(ctypes.string_at(cur, len(keys[0]))) + 1 if cur else 0
        if i in self.next_error:
            raise bpflsm.BpfError(self.next_error[i], "x")
        if i >= len(keys):
            if not self.again:
                raise bpflsm.BpfError(errno.ENOENT, "x")
            i = 0
        ctypes.memmove(nxt, keys[i], len(keys[i]))
        return 0

    def look(self, cmd, fd, key, value=None, flags=0):
        if key in self.look_error:
            raise bpflsm.BpfError(self.look_error[key], "x")
        return self.box[key]


class TheAnchorsMap(unittest.TestCase):
    """El mapa de anclas del conjunto: lo que se lee de todos, lo que no se puede leer y su id en «ids»."""

    def setUp(self):
        self.fs = Bpffs(self)
        self.fs.MAPS = Bpffs.MAPS + ("ids",)

    def test_what_every_set_holds_is_read_and_an_unreadable_one_fails_closed(self):
        g = self.fs.make("/sys/fs/bpf/arx-sec-1")
        g.anchor_put(bpflsm.ANCHOR_PURGE_HANDOFF, 2, 9, 1.5, b"d" * 32)
        g.anchor_put(bpflsm.ANCHOR_PURGE_HANDOFF, 2, 10, 2.5, b"e" * 32, only=True)
        self.assertEqual(list(g.anchors()), [(bpflsm.ANCHOR_PURGE_HANDOFF, 2, 10)])
        self.assertEqual([(e["kind"], e["aux"], e["id"], e["digest"]) for e in bpflsm.anchor_entries()],
                         [(bpflsm.ANCHOR_PURGE_HANDOFF, 2, 10, b"e" * 32)])
        self.fs.sets["/sys/fs/bpf/arx-sec-2"] = {}                          # un conjunto de antes, sin el mapa
        self.assertEqual(len(bpflsm.anchor_entries()), 1)
        with mock.patch.object(bpflsm, "map_items", mock.Mock(side_effect=OSError(errno.EPERM, "denied"))):
            self.assertIsNone(bpflsm.anchor_entries())
            self.assertTrue(selfprotect._holds_handoff("/sys/fs/bpf/arx-sec-1"))   # sin leerlo, no se descarta

    def test_one_that_is_there_is_left_as_it_was(self):
        g = self.fs.make("/sys/fs/bpf/arx-sec-1")
        key = (bpflsm.ANCHOR_KDUMP, 0, 0)
        self.assertTrue(g.anchor_put(*key, 1.5, b"d" * 32, new=True))
        self.assertTrue(g.anchor_put(*key, 2.5, b"e" * 32, new=True))
        self.assertEqual(g.anchors(), {key: (1.5, b"d" * 32)})
        self.assertTrue(g.anchor_put(*key, 3.5, b"f" * 32))
        self.assertEqual(g.anchors(), {key: (3.5, b"f" * 32)})
        for new, error in ((True, errno.EPERM), (False, errno.EEXIST)):
            with mock.patch.object(bpflsm, "map_update", mock.Mock(side_effect=bpflsm.BpfError(error, "x"))), \
                    self.assertRaises(OSError):
                g.anchor_put(*key, 4.5, b"a" * 32, new=new)

    def test_they_are_read_whole(self):
        """El de verdad: lo que no se pudo leer entero es un error, no las que dio tiempo a leer."""
        g = self.fs.make("/sys/fs/bpf/arx-sec-1")
        keys = [bpflsm.anchor_key(bpflsm.ANCHOR_KDUMP, 0, i) for i in range(3)]
        box = {k: bpflsm.anchor_value(1.0, b"d" * 32) for k in keys}
        with mock.patch.object(bpflsm, "map_items", REAL_MAP_ITEMS), KernelMap(box) as kernel:
            self.assertEqual([k[2] for k in g.anchors()], [0, 1, 2])
            self.assertEqual(len(bpflsm.anchor_entries()), 3)
            for at, error in ((0, errno.EPERM), (2, errno.EINTR)):
                kernel.next_error = {at: error}
                with self.assertRaises(OSError):
                    g.anchors()
                self.assertIsNone(bpflsm.anchor_entries())
                self.assertEqual(len(bpflsm.map_items(5, 16, 40)), at)      # para los demás, como siempre
            kernel.next_error, kernel.look_error = {}, {keys[1]: errno.EPERM}
            with self.assertRaises(OSError):
                g.anchors()
            kernel.look_error = {keys[1]: errno.ENOENT}                     # la quitaron entre medias: ya no está
            self.assertEqual([k[2] for k in g.anchors()], [0, 2])

    def test_a_full_map_is_whole_and_one_that_never_ends_is_not(self):
        box = {struct.pack("<I", i): bytes(4) for i in range(4)}
        with KernelMap(box) as kernel:
            self.assertEqual(len(REAL_MAP_ITEMS(5, 4, 4, 4, whole=True)), 4)
            self.assertEqual(len(REAL_MAP_ITEMS(5, 4, 4, 3)), 3)
            kernel.again = True                                             # las claves cambian mientras se lee
            with self.assertRaises(OSError):
                REAL_MAP_ITEMS(5, 4, 4, 4, whole=True)
            self.assertEqual(len(REAL_MAP_ITEMS(5, 4, 4, 4)), 4)

    def test_an_anchors_pin_denied_on_opening_is_not_a_set_without_the_map(self):
        """c38: un error al abrirlo que no es «no está» (EPERM) no es «un conjunto de antes sin el mapa»."""
        self.fs.make("/sys/fs/bpf/arx-sec-1")
        real = bpflsm.obj_get
        with mock.patch.object(bpflsm, "obj_get",
                               lambda path, flags=0: (_ for _ in ()).throw(bpflsm.BpfError(errno.EPERM, "denied"))
                               if path.endswith("anchors") else real(path, flags)):
            self.assertIsNone(bpflsm.anchor_entries())

    def test_pruning_ids_keeps_the_optional_maps_of_the_set(self):
        g = self.fs.make("/sys/fs/bpf/arx-sec-1")
        g.ids = {"who": 1, "files": 2, "episode": 7, "anchors": 8, "l_old": 30}
        for mid in (1, 2, 7, 8, 30):
            self.fs.sets["/sys/fs/bpf/arx-sec-1"]["ids"][struct.pack("<I", mid)] = struct.pack("<I", 1)
        self.assertEqual(g.prune_ids(), 1)
        self.assertEqual(sorted(struct.unpack("<I", k)[0] for k in self.fs.sets["/sys/fs/bpf/arx-sec-1"]["ids"]),
                         [1, 2, 7, 8])
        self.assertEqual(sorted(g.ids), ["anchors", "episode", "files", "who"])


class ThePackageOfArxRunning(unittest.TestCase):
    def test_dnf_run_by_its_interpreter_with_options_counts(self):
        """AlmaLinux 10: `/usr/bin/python3 -s /bin/dnf -y -q remove arx`."""
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        proc = os.path.join(d, "proc")
        for pid, argv in ((30, ["/usr/bin/python3", "-s", "/bin/dnf", "-y", "-q", "remove", "arx"]),
                          (31, ["/usr/bin/python3", "-s", "/tmp/dnf-like.py", "arx"])):
            os.makedirs(os.path.join(proc, str(pid)))
            with open(os.path.join(proc, str(pid), "cmdline"), "wb") as f:
                f.write(b"\0".join(a.encode() for a in argv) + b"\0")
        self.assertTrue(selfprotect.package_transaction(proc))
        shutil.rmtree(os.path.join(proc, "30"))
        self.assertFalse(selfprotect.package_transaction(proc))                    # otro programa: no cuenta


class TheNextGateOfThisBoot(_WithTPM, _Gate):
    """Sin estado, en el mismo arranque: el traspaso decide antes que el contador."""

    SET = "/sys/fs/bpf/arx-sec-1"

    def setUp(self):
        super().setUp()
        self.fs = Bpffs(self)
        self.soft, self.boot = 0, "boot-a"
        for p in (mock.patch.object(selfprotect, "_soft_count", lambda: self.soft),
                  mock.patch.object(selfprotect, "_boot_id", lambda: self.boot),
                  mock.patch.dict(selfprotect._handoff, {"used": None})):
            p.start()
            self.addCleanup(p.stop)
        tpmseal._keys.clear()
        self.addCleanup(tpmseal._keys.clear)

    def _removed(self):
        """Arx en marcha, quitado con el permiso y purgado (el estado, fuera)."""
        self.start()
        self.k.sec = self.fs.make(self.SET, gate=self.k._me())
        self.k.permits["remove"] = _permit()
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)

    def _restart(self):
        self.k = selfprotect.Keeper(selfprotect.gate_config())
        return self.k

    def _said(self, *actions):
        return [e["action"] for e in self.k.events if e["action"] in actions]

    def test_with_the_handoff_it_is_a_first_time(self):
        self._removed()
        self._restart()
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"), [])
        self.assertEqual(selfprotect._handoff["used"]["kind"], bpflsm.ANCHOR_PURGE_HANDOFF)

    def test_without_the_counter_at_that_moment_there_is_no_handoff(self):
        """rev-integra (N2): el TPM que no contesta justo al irse: sin el valor del contador, ningún traspaso (con 0, el
        gate siguiente lo daba por «forged» tras una retirada con permiso); el conjunto se quita, como siempre."""
        with mock.patch.object(tpmseal, "nv_read", lambda: None):
            self._removed()
        self.assertEqual(self.fs.sets, {})
        self._restart()
        self.assertNotEqual(self.k.auth_seal, "empty")

    def test_once_used_it_is_not_taken_again(self):
        with mock.patch.object(tpmseal, "available", lambda: False):   # sin TPM: el contador no lo distingue
            self._removed()
            self._restart()
            used = selfprotect._handoff["used"]
            self.assertIsNotNone(used)
            mine = self.fs.make("/sys/fs/bpf/arx-sec-2")
            mine.anchor_put(bpflsm.ANCHOR_PURGE_SEEN, used["aux"], used["id"], 1.0, used["digest"])
            self.k.close()
            os.unlink(config.state_dir() / accounts.GATE_STATE)
            self._restart()
            self.assertEqual(self.k.auth_seal, "gone")

    def test_a_handoff_of_another_boot_or_soft_reboot_does_not_count(self):
        for change in ("boot", "soft"):
            with self.subTest(change=change):
                self.fs.sets.clear()
                self._removed()
                if change == "boot":
                    self.boot = "boot-b"
                else:
                    self.soft = 1
                self._restart()
                self.assertEqual(self.k.auth_seal, "forged")
                self.boot, self.soft = "boot-a", 0

    def test_a_handoff_with_the_counter_moved_since_does_not_count(self):
        self._removed()
        self.counter.increment()
        self._restart()
        self.assertEqual(self.k.auth_seal, "forged")

    def test_a_set_of_this_boot_without_a_handoff_is_forged(self):
        self.start()
        self.k.sec = self.fs.make(self.SET, gate=self.k._me())
        self.k.close()                                                    # una parada sin permiso
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self._restart()
        self.assertEqual(self.k.auth_seal, "forged")
        self.assertEqual(self._said("self_state_gone"), ["self_state_gone"])

    def test_with_the_tpm_silent_at_the_start_the_handoff_counts_once_it_answers(self):
        """A1-c: retirada con permiso, instalación en el mismo arranque con el TPM callado justo al arrancar."""
        self._removed()
        self.tpm.down = True
        self._restart()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.tpm.down = False
        tpmseal._busy["until"] = 0.0
        self.k.sec = self.fs.make("/sys/fs/bpf/arx-sec-2")                  # el suyo, creado mientras esperaba
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual(self.fs.anchors("/sys/fs/bpf/arx-sec-2", bpflsm.ANCHOR_PURGE_SEEN)[0][0],
                         bpflsm.ANCHOR_PURGE_SEEN)
        self.assertEqual(self._said("self_state_previous", "self_state_gone"), [])

    def test_the_gate_that_takes_the_handoff_marks_it_used_in_its_own_set(self):
        """c13: lo marca el propio gate al crear su conjunto (no la prueba)."""
        self._removed()
        self._restart()
        self.assertIsNotNone(selfprotect._handoff["used"])
        mine = self.fs.make("/sys/fs/bpf/arx-sec-3")
        with mock.patch.object(bpflsm.SecretGuard, "create", classmethod(lambda cls, me, *a, **k: mine)), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: p != self.SET), \
                mock.patch.object(self.k, "_load_held", lambda: None), \
                mock.patch.object(self.k, "_record_set", lambda: None), \
                mock.patch.object(self.k, "_totp_guard_key", lambda: (1, 2, 0)), \
                mock.patch.object(self.k, "_extra_guard", lambda: set(), create=True):
            self.k.sec = None
            self.k.totp_inode = (1, 2)
            self.k._establish_secrets()
        self.assertEqual([k[0] for k in self.fs.anchors("/sys/fs/bpf/arx-sec-3", bpflsm.ANCHOR_PURGE_SEEN)],
                         [bpflsm.ANCHOR_PURGE_SEEN])

    def test_an_unreadable_anchors_map_is_a_set_with_no_handoff(self):
        """c7: sin poder leer las anclas, como un conjunto sin traspaso (nunca como «no hay conjuntos»)."""
        self._removed()
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: None):
            self._restart()
        self.assertEqual(self.k.auth_seal, "forged")

    def test_without_any_set_it_is_the_counter_that_says(self):
        self._removed()
        self.fs.sets.clear()                                              # otro arranque: bpffs vacío
        self._restart()
        self.assertEqual(self.k.auth_seal, "previous")

    def test_without_a_tpm_the_handoff_also_makes_it_a_first_time(self):
        with mock.patch.object(tpmseal, "available", lambda: False):
            self._removed()
            self._restart()
            self.assertEqual(self.k.auth_seal, "empty")
            self.k.close()
            self.fs.sets.clear()
            self.start()
            self.k.sec = self.fs.make(self.SET, gate=self.k._me())
            self.k.close()
            os.unlink(config.state_dir() / accounts.GATE_STATE)
            self._restart()
            self.assertEqual(self.k.auth_seal, "gone")


class TheGateWithATPM(_WithTPM, _Gate):
    """El gate de verdad (el del arnés), con el TPM falso: cómo encuentra su estado al volver."""

    def setUp(self):
        super().setUp()
        tpmseal._keys.clear()
        self.addCleanup(tpmseal._keys.clear)
        self.prog = ["a" * 64, "0.1.2"]
        p = mock.patch.object(selfprotect, "_program_id", lambda: list(self.prog))
        p.start()
        self.addCleanup(p.stop)

    def _stop_with(self, what):
        self.start()
        self.k.permits[what] = {"what": what, "to": "0.1.1.1" if what == "downgrade" else None, "by": "mperez",
                                "until": time.time() + 600, "used_at": None, "gate": True}
        with self.from_package():
            self.assertTrue(self.ask({"op": "permit_check", "what": what, "to": "0.1.1.1"})["permit"])
        with mock.patch.object(selfprotect, "package_transaction", lambda proc="/proc": True):
            self.k.close()                                                        # el paquete lo para

    def _loosen(self):
        p = config.config_path()
        d = json.loads(p.read_text())
        d["protect"] = {"enabled": False}
        p.write_text(json.dumps(d))

    def _restart(self):
        self.k = selfprotect.Keeper(selfprotect.gate_config())
        return self.k

    def _said(self, *actions):
        return [e["action"] for e in self.k.events if e["action"] in actions]

    def test_installed_again_after_it_was_removed_is_an_earlier_installation_critical_and_strict(self):
        self._stop_with("remove")
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self._loosen()
        self._restart()
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"),
                         ["self_state_previous"])
        found = selfprotect.findings([e for e in self.k.events if e["action"] == "self_state_previous"])
        self.assertEqual([(x["sev"], x["kind"]) for x in found], [("crit", "self_tamper")])
        self.assertIn("instalación anterior", found[0]["detail"])
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)        # nada que afloje
        summary = self.k._auth_summary()
        self.assertEqual((summary["state"], summary["missing"]), ("previous", True))

    def test_the_state_deleted_with_its_key_left_behind_is_forged(self):
        self.start()
        self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        tpmseal._key_path(selfprotect.GATE_SEAL).write_bytes(b"AK1" + b"\0" * 32)
        self._restart()
        self.assertEqual(self.k.auth_seal, "forged")
        gone = [e for e in self.k.events if e["action"] == "self_state_gone"]
        self.assertEqual([(e["tpm"], e["while_stopped"]) for e in gone], [(True, True)])
        self.assertEqual(self._said("self_state_previous"), [])

    def test_a_first_installation_on_a_tpm_never_used_by_arx_is_quiet(self):
        self._restart()
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"), [])
        self.assertEqual(self.counter.read(), 1)                # creado después de escribir su estado

    def _sealing_key(self):
        """La llave del estado como la del TPM, desde que el gate la crea (sin ella, «no hay llave»): así el arranque
        siguiente compara el contador con el del estado."""
        made = []

        def key(name, create):
            if create:
                made.append(1)
            return (b"k" * 32, "tpm2") if made else (None, "plain")
        p = mock.patch.object(tpmseal, "_state_key", key)
        p.start()
        self.addCleanup(p.stop)

    def test_on_a_tpm_without_counters_the_first_counter_is_one_and_it_is_a_first_time(self):
        self._sealing_key()
        self._restart()
        self.assertEqual((self.k.auth_seal, self.counter.read()), ("empty", 1))
        self.k.close()
        self._restart()
        self.assertEqual(self.k.auth_seal, "ok")

    def test_a_counter_born_above_one_is_an_earlier_counter_of_this_tpm(self):
        """H3-b: el contador de Arx se quitó (o otro programa usó contadores): el nuevo nace por encima del mayor."""
        self._sealing_key()
        self.tpm.highest = 5
        self._loosen()
        self._restart()
        self.assertEqual(self.k.auth_seal, "previous")
        ev = [e for e in self.k.events if e["action"] == "self_state_previous"]
        self.assertEqual([e.get("counter") for e in ev], [6])
        found = selfprotect.findings(ev)
        self.assertEqual([x["sev"] for x in found], ["crit"])
        self.assertIn("otro programa", found[0]["detail"])
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)        # nada que afloje
        self.assertEqual(json.loads((config.state_dir() / accounts.GATE_STATE).read_text())["tpm"]["nv"], 6)
        self.k.close()
        self._restart()
        self.assertEqual(self.k.auth_seal, "ok")                                  # H3: ni «rolled_back» después

    def test_a_first_start_cut_before_its_counter_is_still_a_first_time_after(self):
        with mock.patch.object(tpmseal, "state_commit", lambda obj: None):
            self._restart()                                      # el estado escrito; el contador, sin crear
        self.assertEqual(tpmseal._nv_seen(), 0)
        self.k.close()
        self._restart()
        self.assertIn(self.k.auth_seal, selfprotect.SEALED_GOOD)
        self.assertEqual(self._said("self_state_previous", "self_state_gone", "self_state_tampered"), [])

    def test_a_tpm_silent_at_the_start_is_looked_at_again(self):
        self.start()
        self.k.close()
        os.unlink(config.state_dir() / accounts.GATE_STATE)
        self.tpm.down = True
        self._restart()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.assertEqual(self._said("self_state_unchecked"), ["self_state_unchecked"])
        self.assertEqual(self.k.auth["prudent"]["why"], "unavailable")
        self.tpm.down = False
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertEqual(self.k.sealed["verdict"], "previous")
        self.assertEqual(self._said("self_state_previous"), ["self_state_previous"])
        self.assertEqual(self.k.auth["prudent"]["why"], "previous")              # lo remoto sigue esperando

    def test_an_earlier_installation_checked_late_stays_strict(self):
        """c21: sin estado, el TPM callado al arrancar y después «previous»: del disco sigue sin tomarse lo que afloja."""
        self.counter.ensure()
        self.counter.increment()
        self._loosen()
        self.tpm.down = True
        self._restart()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.tpm.down = False
        tpmseal._busy["until"] = 0.0
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth_seal, "previous")
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)
        self.assertNotIn("previous", [x for x in (self.k.sealed or {}).get("photos") or {}])

    def test_a_tpm_silent_at_the_start_and_never_used_is_a_first_time_once_it_answers(self):
        self.tpm.down = True
        self._restart()
        self.assertEqual(self.k.auth_seal, "unavailable")
        self.tpm.down = False
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth_seal, "empty")
        self.assertNotIn("prudent", self.k.auth)
        self.assertEqual(self._said("self_state_previous", "self_state_tampered"), [])

    def test_back_to_the_same_version_after_a_downgrade_compares_with_what_was_sealed(self):
        self._stop_with("downgrade")
        self._loosen()
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], True)
        self.assertEqual(self._said("self_reseal_unused"), ["self_reseal_unused"])
        self.assertTrue(selfprotect.settings(selfprotect.gate_config())["enabled"])

    def test_another_version_installed_takes_the_disk(self):
        self._stop_with("downgrade")
        self._loosen()
        self.prog = ["b" * 64, "0.1.2"]
        self._restart()
        self.assertIs(self.k.files["config"]["protect"]["enabled"], False)
        self.assertFalse(selfprotect.settings(self.k.cfg)["enabled"])            # y es lo que aplica (W4)


class TheFirstSaveCarriesTheLock(_WithTPM, _Gate):
    """rev-integra3 (W1): sin referencia, «locked» va ya en el primer guardado del arranque. Si de ese arranque solo entra
    ese guardado y el gate se corta, el arranque siguiente tampoco toma el fichero."""
    OTHER = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

    def setUp(self):
        super().setUp()
        made = []

        def key(name, create):
            if create:
                made.append(1)
            return (b"k" * 32, "tpm2") if made else (None, "plain")
        p = mock.patch.object(tpmseal, "_state_key", key)
        p.start()
        self.addCleanup(p.stop)

    def _restart(self):
        self.k = selfprotect.Keeper(selfprotect.gate_config())
        return self.k

    def test_only_the_first_save_gets_in_and_the_file_stays_out(self):
        self.counter.ensure()
        self.counter.increment()                                   # un contador de antes: sin referencia
        (config.state_dir() / selfprotect.TOTP_FILE).write_text(json.dumps({"v": 1, "secrets": {"mperez": self.OTHER}}))
        real, n = selfprotect.Keeper._persist_auth, []

        def first_only(k, now=False):
            n.append(1)
            return real(k, now) if len(n) == 1 else False
        with mock.patch.object(selfprotect.Keeper, "_persist_auth", first_only):
            self._restart()
        self.assertEqual(self.k.totp_wait_why, "unverified")
        self._restart()                                            # sin close: el gate se cortó
        self.assertNotEqual(self.k.accts["secrets"].get("mperez"), self.OTHER)
        self.assertTrue(self.k.totp_wait)

    def test_a_counter_born_above_one_seals_the_lock_in_its_own_save(self):
        """_first_counter: el contador recién creado nace por encima de 1 (hubo otro en este TPM): «locked» va en su
        propio guardado, no en uno después."""
        self.tpm.highest = 5
        (config.state_dir() / selfprotect.TOTP_FILE).write_text(json.dumps({"v": 1, "secrets": {"mperez": self.OTHER}}))
        real, n = selfprotect.Keeper._persist_auth, []

        def two_only(k, now=False):
            n.append(1)
            return real(k, now) if len(n) <= 2 else False
        with mock.patch.object(selfprotect.Keeper, "_persist_auth", two_only):
            self._restart()
        self.assertEqual(self.k.auth_seal, "previous")
        self._restart()                                            # sin close
        self.assertNotEqual(self.k.accts["secrets"].get("mperez"), self.OTHER)


if __name__ == "__main__":
    unittest.main()
