"""rc10 · B97: un ejecutable «sin paquete» o «sin verificar» mientras un gestor de paquetes trabaja no se confina: se
vuelve a juzgar, como nuevo, cuando la transacción termina (Rocky 9: instalar podman confinó NetworkManager-dispatcher).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402

F = {"kind": "executables", "sev": "med", "set": "executables", "item": "/usr/libexec/nm-dispatcher",
     "detail": "new in executables: /usr/libexec/nm-dispatcher",
     "provenance": {"verified": False, "package": "NetworkManager", "reason": "unknown package"},
     "target": {"exe": "/usr/libexec/nm-dispatcher"}}


class Recheck(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_CONFIG_DIR", "c"), ("ARX_STATE_DIR", "s")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))

    def test_during_a_transaction_it_waits_and_is_judged_again_after(self):
        with mock.patch.object(response, "_package_manager_running", return_value=True):
            plan = response.classify(F)
            self.assertEqual(plan["tier"], 0)
            self.assertTrue(plan.get("recheck_tx"))
            o1 = response.handle(dict(F), enforce=False)
            self.assertTrue(o1["new"])
            o2 = response.handle(dict(F), enforce=False)
            self.assertFalse(o2["new"])                      # mientras dure, no se repite
        with mock.patch.object(response, "_package_manager_running", return_value=False):
            self.assertNotEqual(response.classify(F).get("recheck_tx"), True)
            o3 = response.handle(dict(F), enforce=False)
            self.assertTrue(o3["new"])                       # terminó: otra vez, como nuevo
            o4 = response.handle(dict(F), enforce=False)
            self.assertFalse(o4["new"])

    def test_package_manager_detection_by_its_lock(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        lock = d / "lock-frontend"
        lock.write_text("")
        st = os.stat(lock)
        dev = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
        locks = d / "locks"
        locks.write_text(f"1: POSIX  ADVISORY  WRITE 4242 {dev} 0 EOF\n")
        with mock.patch.object(response, "_real_pkg_manager", side_effect=lambda pid: pid == 4242):
            self.assertTrue(response._package_manager_running((str(lock),), str(locks)))
            locks.write_text(f"1: FLOCK  ADVISORY  READ 4242 {dev} 0 EOF\n")     # uno compartido: cualquiera
            self.assertFalse(response._package_manager_running((str(lock),), str(locks)))
            locks.write_text(f"1: POSIX  ADVISORY  WRITE 777 {dev} 0 EOF\n")     # no es un gestor de paquetes
            self.assertFalse(response._package_manager_running((str(lock),), str(locks)))
        locks.write_text("1: POSIX  ADVISORY  WRITE 4242 08:01:99999999 0 EOF\n")   # otro fichero
        self.assertFalse(response._package_manager_running((str(lock),), str(locks)))   # un nombre no basta

    def test_real_package_manager_by_uid_and_exe(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)

        def proc(pid, uid, exe, argv):
            (d / str(pid)).mkdir()
            (d / str(pid) / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            os.symlink(exe, d / str(pid) / "exe")
            (d / str(pid) / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
        proc(1, 0, "/usr/bin/python3.9", ["/usr/bin/python3", "/usr/bin/dnf", "install", "x"])
        proc(2, 1000, "/usr/bin/flock", ["flock", "-s", "/var/lib/rpm/.rpm.lock", "sleep"])
        proc(3, 0, "/usr/bin/dpkg", ["dpkg", "-i", "x.deb"])
        proc(4, 0, "/usr/bin/sleep", ["apt", "1d"])                    # exec -a apt
        self.assertTrue(response._real_pkg_manager(1, str(d)))
        self.assertFalse(response._real_pkg_manager(2, str(d)))
        self.assertTrue(response._real_pkg_manager(3, str(d)))
        self.assertFalse(response._real_pkg_manager(4, str(d)))

    def test_the_wait_is_capped(self):
        import json
        with mock.patch.object(response, "_package_manager_running", return_value=True):
            response.handle(dict(F), enforce=False)
            path = response._findings_path()
            st = json.loads(Path(path).read_text())
            fp = response.fingerprint(F)
            st[fp]["recheck_tx"] = 1.0                           # hace muchísimo
            Path(path).write_text(json.dumps(st))
            self.assertNotEqual(response.classify(F, tx_wait_over=True).get("recheck_tx"), True)


class OwnConfineDropin(unittest.TestCase):
    """B98: el drop-in de confinamiento (systemd < 254) es de Arx: registrado al escribirlo, retirado al quitarlo."""

    def test_registered_and_retired(self):
        import hashlib
        from arx.modules import integrity
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_CONFIG_DIR", "c"), ("ARX_STATE_DIR", "s")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        with mock.patch.object(response, "_systemd_nftset", return_value=False), \
                mock.patch.object(response, "_SYSTEMD_DIR", d), \
                mock.patch.object(response.subprocess, "run"):
            response._pin_confinement("nm.service", "system.slice/nm.service", "confined2")
            path = os.path.join(d, "nm.service.d", response._CONFINE_DROPIN)
            own = integrity.own_artifacts()
            self.assertEqual(own.get(path), hashlib.sha256(Path(path).read_bytes()).hexdigest())
            with mock.patch("arx.modules.baseline.adopt_integrity_files"):
                response._unpin_confinement("nm.service")
            self.assertNotIn(path, integrity.own_artifacts())
            self.assertFalse(os.path.exists(path))


if __name__ == "__main__":
    unittest.main()
