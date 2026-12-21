"""0.1.2 · apagado: lo que se escribe por descriptor en un directorio de Arx, y la parada por un apagado que no ocurrió.

  · el descriptor se mira después del juicio de los directorios (lo de encima, ya quitado de delante) y contra lo
    recordado de su directorio de Arx: el mismo dispositivo y el mismo directorio de su sistema de ficheros;
  · la última parada anotada en el registro encadenado, «por apagado» y con su arranque, basta para decirlo al volver
    el guardián en el mismo arranque;
  · algo montado dentro de un directorio de Arx que no montó el propio proceso es como lo de encima."""
import errno
import json
import os
import sys
import time
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import test_0112_apagado_final as t  # noqa: E402

from arx import config, sdbus  # noqa: E402
from arx.modules import selfprotect, service  # noqa: E402


class _Root(t._Clean):
    def setUp(self):
        super().setUp()
        self.addCleanup(config._rest_guard.update, roots=())
        self.addCleanup(config._cover_judged.update, at=float("-inf"), away=[])
        self.addCleanup(config.forget_places)
        config._cover_judged.update(at=float("-inf"), away=[])
        self.root = os.path.realpath(os.path.join(self.d, "estado"))
        os.makedirs(self.root)
        config.enforce_rest([self.root])
        config.remember_places({self.root: config._fs_id(self.root)}, [], [])
        self.fd = os.open(self.root, os.O_RDONLY)
        self.addCleanup(os.close, self.fd)


class TheDescriptorAfterTheJudgement(_Root):
    """Un descriptor abierto con algo montado encima: el juicio lo quita de delante y después el descriptor ya no es
    el del directorio: no escribe."""

    def test_opened_while_covered_it_does_not_write(self):
        covered = {"on": True}
        real = os.readlink

        def mnt_id(x):
            return 77 if x == self.fd else (77 if covered["on"] else 1)

        def judge():
            covered["on"] = False
            return []
        with mock.patch.object(config, "mnt_id", mnt_id), \
                mock.patch.object(config.os, "readlink", lambda x, *a, **k: self.root if "/proc/self/fd/" in str(x)
                                  else real(x, *a, **k)), \
                mock.patch.object(config, "_raw_away", lambda: [self.root] if covered["on"] else []), \
                mock.patch.object(config, "places_away", judge):
            with self.assertRaises(OSError) as cm:
                config._cover_check("os.rename", (os.path.join(self.root, "y"), "x", None, self.fd))
            self.assertEqual(cm.exception.errno, errno.EROFS)
            self.assertFalse(covered["on"])
            covered["on"] = True
            with self.assertRaises(OSError):
                config.write_check(os.path.join(self.root, "x"), self.fd)

    def test_the_same_mount_before_and_after_writes(self):
        with mock.patch.object(config, "mnt_id", lambda x: 1):
            config.write_check(os.path.join(self.root, "x"), self.fd)


class TheDescriptorAgainstWhatWasRemembered(_Root):
    """Con el directorio ya juzgado, el descriptor tiene además el dispositivo y el directorio recordados."""

    def test_another_device_than_the_remembered_one(self):
        want = dict(config.places_ref()[self.root])
        config._places["ref"][self.root] = dict(want, dev=want["dev"] + 1, fsid=(want.get("fsid") or 0) + 1)
        with mock.patch.object(config, "_raw_away", lambda: []):
            with self.assertRaises(OSError):
                config.write_check(os.path.join(self.root, "x"), self.fd)
        config._places["ref"][self.root] = want
        with mock.patch.object(config, "_raw_away", lambda: []):
            config.write_check(os.path.join(self.root, "x"), self.fd)

    def test_another_directory_of_the_same_disk(self):
        config._places["ref"][self.root]["src"] = "/estado"
        with mock.patch.object(config, "_raw_away", lambda: []), \
                mock.patch.object(config, "mount_at", lambda path, host=False, info=None: (None, None)):
            with mock.patch.object(config, "_fd_src", lambda fd: "/estado.falso"):
                self.assertFalse(config._fd_in_place(self.fd, os.path.join(self.root, "x")))
            with mock.patch.object(config, "_fd_src", lambda fd: "/estado"):
                self.assertTrue(config._fd_in_place(self.fd, os.path.join(self.root, "x")))
            path = os.path.join(self.root, "sub", "x")
            os.makedirs(os.path.dirname(path))
            sub = os.open(os.path.dirname(path), os.O_RDONLY)
            self.addCleanup(os.close, sub)
            with mock.patch.object(config, "_fd_src", lambda fd: "/estado/sub"):
                self.assertTrue(config._fd_in_place(sub, path))
            with mock.patch.object(config, "_fd_src", lambda fd: "/estado"):
                self.assertFalse(config._fd_in_place(sub, path))


class TheLastStopInTheChainedLog(t._Clean):
    """Sin la marca de /run ni la comprobación de los 10 min, la última parada anotada, «por apagado» y del mismo
    arranque, basta: crítico al volver el guardián, una vez."""

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run"),
                                         "ARX_STATE_DIR": os.path.join(self.d, "s")})
        p.start()
        self.addCleanup(p.stop)
        self.boot, self.soft = "arranque-1", 0
        self.recorded, self.told = [], []
        from arx.modules import response, witness

        def record(ev, **kw):
            self.recorded.append(ev)
            path = response._incidents_path()
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "a") as f:
                f.write(json.dumps(ev) + "\n")
        for p in (mock.patch.object(response, "record", record),
                  mock.patch.object(service, "_notify_and_record", lambda *a, **k: self.told.append(a)),
                  mock.patch.object(service, "_final_beat", lambda why: None),
                  mock.patch.object(service, "_restart_job", lambda: False),
                  mock.patch.object(service, "_schedule_shutdown_check", lambda after_s=600: True),
                  mock.patch.object(service, "PLANNED_STOP", os.path.join(self.d, "no")),
                  mock.patch.object(witness, "pause_info", lambda: None),
                  mock.patch.object(selfprotect, "_boot_id", lambda: self.boot),
                  mock.patch.object(sdbus, "manager_property", lambda name, path=None:
                                    {"SoftRebootsCount": self.soft, "SystemState": "running"}.get(name)),
                  mock.patch.object(sdbus, "show", lambda unit, props, path=None: {"ActiveState": "active"}),
                  mock.patch.object(service.runcmd, "run", lambda argv, **kw: mock.Mock(stdout="stopping\n",
                                                                                       returncode=0))):
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(service.stopped(env={"SERVICE_RESULT": "success", "EXIT_CODE": "exited",
                                              "EXIT_STATUS": "0"}), 0)
        os.unlink(service._stop_mark())

    def test_without_the_mark_the_log_says_it(self):
        self.assertEqual(service.shutdown_stop_check(at_start=True), 1)
        self.assertEqual([e["sev"] for e in self.recorded], ["low", "crit"])
        self.assertEqual(len(self.told), 1)
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)          # una vez

    def test_after_a_reboot_or_a_soft_reboot_nothing(self):
        self.boot = "arranque-2"
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)
        self.boot, self.soft = "arranque-1", 1
        self.assertEqual(service.shutdown_stop_check(at_start=True), 0)
        self.assertEqual(self.told, [])


def _m(mid, point, parent=1, root="/"):
    return {"id": mid, "parent": parent, "dev": os.makedev(254, 1), "root": root, "point": point, "fstype": "tmpfs",
            "source": "x"}


class SomethingMountedInside(_Root):
    """Un montaje con su punto dentro de un directorio de Arx (vault/, act/…) que no montó este proceso: el directorio
    no está como era; se juzga, se quita de delante del de arriba al de abajo, y si no se puede, no se escribe."""

    def setUp(self):
        super().setUp()
        self.addCleanup(config._places.update, held=[])
        self.addCleanup(lambda: config._inner.update(accepted=set()))
        self.table = [_m(10, os.path.dirname(self.root)), _m(20, os.path.join(self.root, "vault"), parent=10),
                      _m(21, os.path.join(self.root, "vault", "x"), parent=20)]
        p = mock.patch.object(config, "mount_table", lambda info=None: list(self.table))
        p.start()
        self.addCleanup(p.stop)

    def test_it_is_not_as_it_was(self):
        self.assertEqual(config._raw_away(), [self.root])
        self.assertEqual([m["id"] for m in config.inner_foreign(self.root)], [21, 20])     # el de arriba primero
        for m in self.table[1:]:
            config.accept_inner(m)
        self.assertEqual(config._raw_away(), [])                                            # los aceptados
        self.table[1] = dict(self.table[1], source="otro")                                  # el mismo id, otro origen
        self.assertEqual([m["id"] for m in config.inner_foreign(self.root)], [20])

    def test_taken_off_from_the_top_in_its_own_namespace(self):
        taken = []

        def umount(point):
            taken.append(point)
            self.table = [m for m in self.table if m["point"] != point]
            return True
        want = config.places_ref()[self.root]
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: True), \
                mock.patch.object(selfprotect, "_umount_detach", umount):
            self.assertTrue(selfprotect.detach_over(self.root, want))
        self.assertEqual(taken, [os.path.join(self.root, "vault", "x"), os.path.join(self.root, "vault")])
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: False):
            self.table.append(_m(30, os.path.join(self.root, "act")))
            self.assertFalse(selfprotect.detach_over(self.root, want))

    def test_judged_like_something_over_it(self):
        config.set_places_judge(selfprotect.judge_places)
        with mock.patch.object(selfprotect, "detach_over", lambda path, want, tries=8: False), \
                mock.patch.object(sdbus, "show_many", lambda names, props, path=None: {}):
            self.assertEqual(config.places_away(), [self.root])
        self.assertEqual(config.places_held(), [self.root])
        self.assertEqual(config.take_covered(), [self.root])
        with self.assertRaises(OSError):
            config.write_check(os.path.join(self.root, "vault", "f"))

    def test_a_descriptor_on_it_is_not_in_its_directory(self):
        path = os.path.join(self.root, "vault", "f")
        with config.rest_exempt():
            os.makedirs(os.path.dirname(path))
        dfd = os.open(os.path.dirname(path), os.O_RDONLY)
        self.addCleanup(os.close, dfd)
        ids = {dfd: 20}
        with mock.patch.object(config, "mount_at", lambda p, host=False, info=None: (self.table[0], p)), \
                mock.patch.object(config, "mnt_id", lambda fd: ids.get(fd, 20)):
            self.assertFalse(config._fd_in_place(dfd, path))
            config.accept_inner(self.table[1])
            self.assertTrue(config._fd_in_place(dfd, path))

    def test_the_system_still_sees_it(self):
        with mock.patch.object(selfprotect, "host_dev", lambda p: config.places_ref()[self.root]["dev"]), \
                mock.patch.object(config, "place_src", lambda p, host=False, info=None: None):
            for m in self.table[1:]:
                config.accept_inner(m)                              # aceptados aquí: en el sistema no cuentan
            self.assertEqual(selfprotect.host_covered(), [self.root])


class TakenOffItGoesOnWriting(SomethingMountedInside):
    """Lo de dentro, quitado de delante bien: el directorio vuelve a estar como era y se escribe en él."""

    def test_after_the_judgement_it_writes(self):
        config.set_places_judge(selfprotect.judge_places)

        def umount(point):
            self.table = [m for m in self.table if m["point"] != point]
            return True
        with mock.patch.object(selfprotect, "own_mount_ns", lambda: True), \
                mock.patch.object(selfprotect, "_umount_detach", umount), \
                mock.patch.object(sdbus, "show_many", lambda names, props, path=None: {}):
            self.assertEqual(config.places_away(), [])
            config.write_check(os.path.join(self.root, "f"))           # no lanza
        self.assertEqual(config.take_covered(), [self.root])
        self.assertEqual(config.places_held(), [])


class WhatFstabDeclaresInside(SomethingMountedInside):
    """Lo montado dentro que /etc/fstab declara en ese punto (la cuarentena en su propio disco) es de este arranque:
    ni encima ni aviso; lo que se monte en su lugar con otro origen, sí."""

    def fstab(self, rows):
        path = os.path.join(self.d, "fstab")
        with open(path, "w") as f:
            f.write("\n".join(rows) + "\n")
        return mock.patch.object(selfprotect, "FSTAB", path)

    def test_declared_is_of_this_boot(self):
        self.table = self.table[:2]
        vault = os.path.join(self.root, "vault")
        config.set_places_judge(selfprotect.judge_places)
        with self.fstab([f"x {vault} tmpfs defaults 0 0"]), \
                mock.patch.object(selfprotect, "detach_over", lambda path, want, tries=8: self.fail("no se quita")), \
                mock.patch.object(sdbus, "show_many", lambda names, props, path=None: {}):
            self.assertEqual(config.places_away(), [])
            self.assertEqual(config.take_covered(), [])
            with mock.patch.object(selfprotect, "host_dev", lambda p: config.places_ref()[self.root]["dev"]), \
                    mock.patch.object(config, "place_src", lambda p, host=False, info=None: None):
                self.assertEqual(selfprotect.host_covered(), [])
        self.table[1] = dict(self.table[1], id=40, source="/dev/otro")         # otro, en su lugar
        with self.fstab([f"x {vault} tmpfs defaults 0 0"]), \
                mock.patch.object(selfprotect, "detach_over", lambda path, want, tries=8: False), \
                mock.patch.object(sdbus, "show_many", lambda names, props, path=None: {}):
            self.assertEqual(config.places_away(), [self.root])


class TheLogCutWhileStopped(t._Clean):
    """Con Arx parado, root quita la marca de /run y recorta el registro en un límite de línea: el ancla que guardó el
    gate en el núcleo lo dice al volver el guardián en el mismo arranque (crítico de registro recortado y de apagado
    que no ocurrió), una vez."""

    def setUp(self):
        super().setUp()
        p = mock.patch.dict(os.environ, {"ARX_RUN_DIR": os.path.join(self.d, "run"),
                                         "ARX_STATE_DIR": os.path.join(self.d, "s")})
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.d, "s"))

    def test_the_anchor_says_it(self):
        from arx.modules import bpflsm, response
        anchors = [{"kind": bpflsm.ANCHOR_STOP_SHUTDOWN, "aux": 0, "id": 41, "at": time.time(),
                    "digest": selfprotect.stop_digest("h41", "b1")}]
        recorded, asked = [], []

        def ask(req, timeout=3.0):
            asked.append(req)
            if req.get("op") == "stop_anchor_seen":
                anchors.append({"kind": bpflsm.ANCHOR_STOP_SEEN, "aux": req["aux"], "id": req["seq"], "at": 0,
                                "digest": req["digest"]})
            return {"ok": True}
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: list(anchors)), \
                mock.patch.object(selfprotect, "_boot_id", lambda: "b1"), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(sdbus, "manager_property", lambda name, path=None:
                                  {"SoftRebootsCount": 0, "SystemState": "running"}.get(name)), \
                mock.patch.object(sdbus, "show", lambda unit, props, path=None: {"ActiveState": "active"}), \
                mock.patch.object(service, "_notify_and_record", lambda *a, **k: None), \
                mock.patch.object(response, "record", lambda ev, **k: recorded.append(ev) or {}):
            self.assertEqual(service.shutdown_stop_check(at_start=True), 1)
            self.assertEqual(service.shutdown_stop_check(at_start=True), 0)          # una vez
        self.assertEqual([(e["kind"], e["sev"]) for e in recorded], [("self_stopped", "crit"), ("self_tamper", "crit")])
        self.assertIn("recortó", recorded[1]["detail"])

    def test_after_a_soft_reboot_its_anchor_is_not_this_boots(self):
        from arx.modules import bpflsm
        anchors = [{"kind": bpflsm.ANCHOR_STOP_SHUTDOWN, "aux": 0, "id": 41, "at": time.time(), "digest": "x"}]
        with mock.patch.object(bpflsm, "anchor_entries", lambda root=None: list(anchors)):
            self.assertIsNone(service._stop_anchor_now(1))
            self.assertIsNotNone(service._stop_anchor_now(0))


if __name__ == "__main__":
    unittest.main()
