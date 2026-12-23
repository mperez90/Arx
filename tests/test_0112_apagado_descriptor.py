"""0.1.2 · apagado: lo que se escribe por descriptor en un directorio de Arx, y la parada por un apagado que no ocurrió.

  · el descriptor se mira después del juicio de los directorios (lo de encima, ya quitado de delante) y contra lo
    recordado de su directorio de Arx: el mismo dispositivo y el mismo directorio de su sistema de ficheros;
  · la última parada anotada en el registro encadenado, «por apagado» y con su arranque, basta para decirlo al volver
    el guardián en el mismo arranque."""
import errno
import json
import os
import sys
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


if __name__ == "__main__":
    unittest.main()
